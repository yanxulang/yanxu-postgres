use crate::abi::{self, DropResource, NativeHost};
use crate::data::Data;
use bytes::BytesMut;
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, SecondsFormat, Utc};
use postgres::config::SslMode;
use postgres::error::SqlState;
use postgres::fallible_iterator::FallibleIterator;
use postgres::types::{FromSql, IsNull, Kind, ToSql, Type, to_sql_checked};
use postgres::{Client, Config, Error as PgError, NoTls, Row, Statement};
use postgres_rustls::MakeTlsConnector;
use rust_decimal::Decimal;
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ffi::c_void;
use std::io::Cursor;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use uuid::Uuid;

const CONNECTION_MAGIC: u64 = 0x5941_4e58_5550_4753;
const MAX_SQL_BYTES: usize = 1024 * 1024;
const MAX_PARAMETERS: usize = 65_535;
const MAX_ROWS: usize = 100_000;
const MAX_COLUMNS: usize = 1024;
const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 16 * 1024;
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

pub static CONNECTION_TYPE: &[u8] = b"yanxu.postgres.connection";

#[derive(Clone, Copy)]
pub struct HostApi(pub NativeHost);

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Operation {
    Open = 1,
    Execute = 2,
    Query = 3,
    Information = 4,
    Close = 5,
}

impl Operation {
    pub fn from_context(context: *mut c_void) -> Option<Self> {
        match context as usize {
            1 => Some(Self::Open),
            2 => Some(Self::Execute),
            3 => Some(Self::Query),
            4 => Some(Self::Information),
            5 => Some(Self::Close),
            _ => None,
        }
    }
}

pub struct ResourceOutput {
    resource: *mut c_void,
    pub type_name: &'static [u8],
    pub parent: u64,
    pub drop_resource: DropResource,
}

impl ResourceOutput {
    fn new<T>(resource: Box<T>, type_name: &'static [u8], drop_resource: DropResource) -> Self {
        Self {
            resource: Box::into_raw(resource).cast::<c_void>(),
            type_name,
            parent: 0,
            drop_resource,
        }
    }

    pub fn take_resource(&mut self) -> *mut c_void {
        std::mem::replace(&mut self.resource, std::ptr::null_mut())
    }
}

impl Drop for ResourceOutput {
    fn drop(&mut self) {
        if !self.resource.is_null() {
            unsafe { (self.drop_resource)(self.resource) };
        }
    }
}

pub enum Output {
    Value(Data),
    Resource(ResourceOutput),
}

pub struct ConnectionResource {
    magic: u64,
    client: Option<Client>,
    tls_mode: String,
    server_version: String,
}

struct OpenSettings {
    config: Config,
    tls_mode: TlsMode,
    tls_label: String,
    root_pem: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TlsMode {
    Disable,
    Prefer,
    Require,
}

struct QueryOutput {
    columns: Vec<String>,
    rows: Vec<Data>,
    metadata: Vec<Data>,
}

enum QueryFailure {
    Database(PgError),
    Limit(&'static str),
}

impl From<PgError> for QueryFailure {
    fn from(error: PgError) -> Self {
        Self::Database(error)
    }
}

#[derive(Debug)]
struct BoundValue(Data);

#[derive(Debug)]
struct RawValue(Vec<u8>);

impl<'a> FromSql<'a> for RawValue {
    fn from_sql(_: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn Error + Sync + Send>> {
        Ok(Self(raw.to_vec()))
    }

    fn accepts(_: &Type) -> bool {
        true
    }
}

impl ToSql for BoundValue {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut BytesMut,
    ) -> Result<IsNull, Box<dyn Error + Sync + Send>> {
        encode_parameter(&self.0, ty, out)
    }

    fn accepts(ty: &Type) -> bool {
        parameter_type_supported(ty)
    }

    to_sql_checked!();
}

pub unsafe fn call(
    operation: Operation,
    arguments: &[Data],
    host: HostApi,
) -> Result<Output, &'static str> {
    match operation {
        Operation::Open => open(arguments).map(Output::Resource),
        Operation::Execute | Operation::Query => {
            require_count(arguments, 3)?;
            let client = unsafe { connection(arguments, host) }?;
            let sql = text(&arguments[1])?;
            let parameters = parameters(&arguments[2])?;
            let value = if matches!(operation, Operation::Query) {
                query_sql(client, sql, parameters)
            } else {
                execute_sql(client, sql, parameters)
            };
            Ok(Output::Value(value))
        }
        Operation::Information => {
            require_count(arguments, 1)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(information(resource)))
        }
        Operation::Close => {
            require_count(arguments, 1)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            resource.client.take();
            Ok(Output::Value(success_response(0, BTreeMap::new())))
        }
    }
}

fn open(arguments: &[Data]) -> Result<ResourceOutput, &'static str> {
    require_count(arguments, 1)?;
    let values = map(&arguments[0])?;
    let settings = parse_open_settings(values)?;
    let mut client = connect(
        settings.config,
        settings.tls_mode,
        settings.root_pem.as_deref(),
    )?;
    let server_version = client
        .query_one("SHOW server_version", &[])
        .ok()
        .and_then(|row| row.try_get::<_, String>(0).ok())
        .unwrap_or_else(|| "unknown".into());
    let resource = ConnectionResource {
        magic: CONNECTION_MAGIC,
        client: Some(client),
        tls_mode: settings.tls_label,
        server_version,
    };
    Ok(ResourceOutput::new(
        Box::new(resource),
        CONNECTION_TYPE,
        drop_connection,
    ))
}

fn parse_open_settings(values: &BTreeMap<String, Data>) -> Result<OpenSettings, &'static str> {
    let mut config = match values.get("地址") {
        None => Config::new(),
        Some(Data::String(address))
            if valid_config_text(address) && address.len() <= MAX_CONFIG_BYTES =>
        {
            Config::from_str(address).map_err(|_| "POSTGRES_OPEN_ADDRESS")?
        }
        Some(_) => return Err("POSTGRES_OPEN_ADDRESS"),
    };
    if let Some(value) = values.get("主机") {
        let host = value.as_text().ok_or("POSTGRES_OPEN_HOST")?;
        if !valid_config_text(host) || host.is_empty() || host.len() > 255 {
            return Err("POSTGRES_OPEN_HOST");
        }
        config.host(host);
    } else if config.get_hosts().is_empty() {
        config.host("localhost");
    }
    if values.contains_key("端口") {
        config.port(optional_integer(values, "端口", 5432, 1, 65_535)? as u16);
    } else if config.get_ports().is_empty() {
        config.port(5432);
    }
    if values.contains_key("用户") {
        config.user(required_text(values, "用户", 512)?);
    }
    if values.contains_key("数据库") {
        config.dbname(required_text(values, "数据库", 512)?);
    }
    if config.get_user().is_none() || config.get_dbname().is_none() {
        return Err("POSTGRES_OPEN_CONFIG");
    }
    if let Some(password) = values.get("密码") {
        let password = password.as_text().ok_or("POSTGRES_OPEN_PASSWORD")?;
        if !valid_config_text(password) || password.len() > MAX_CONFIG_BYTES {
            return Err("POSTGRES_OPEN_PASSWORD");
        }
        config.password(password);
    }
    if let Some(application) = values.get("应用名") {
        let application = application.as_text().ok_or("POSTGRES_OPEN_APPLICATION")?;
        if !valid_config_text(application) || application.len() > 256 {
            return Err("POSTGRES_OPEN_APPLICATION");
        }
        config.application_name(application);
    }
    let options = match values.get("选项") {
        None => None,
        Some(Data::Map(options)) => Some(options),
        Some(_) => return Err("POSTGRES_OPEN_OPTIONS"),
    };
    let timeout = options
        .and_then(|options| options.get("连接超时毫秒"))
        .or_else(|| values.get("连接超时毫秒"));
    let timeout = match timeout {
        None => 10_000,
        Some(Data::Integer(value)) if (1..=604_800_000).contains(value) => *value,
        _ => return Err("POSTGRES_OPEN_TIMEOUT"),
    };
    config.connect_timeout(Duration::from_millis(timeout as u64));
    let tls_label = optional_text(values, "TLS", "验证完整")?;
    let tls_mode = match tls_label {
        "禁用" => TlsMode::Disable,
        "优先" => TlsMode::Prefer,
        "要求" | "验证完整" => TlsMode::Require,
        _ => return Err("POSTGRES_OPEN_TLS"),
    };
    config.ssl_mode(match tls_mode {
        TlsMode::Disable => SslMode::Disable,
        TlsMode::Prefer => SslMode::Prefer,
        TlsMode::Require => SslMode::Require,
    });
    let root_pem = options
        .and_then(|options| options.get("根证书PEM"))
        .or_else(|| values.get("根证书PEM"))
        .map(|value| {
            let value = value.as_text().ok_or("POSTGRES_OPEN_TLS_ROOT")?;
            if value.len() > 1024 * 1024 || value.as_bytes().contains(&0) {
                return Err("POSTGRES_OPEN_TLS_ROOT");
            }
            Ok(value.to_owned())
        })
        .transpose()?;
    Ok(OpenSettings {
        config,
        tls_mode,
        tls_label: tls_label.to_owned(),
        root_pem,
    })
}

fn connect(
    config: Config,
    tls_mode: TlsMode,
    root_pem: Option<&str>,
) -> Result<Client, &'static str> {
    match tls_mode {
        TlsMode::Disable => config.connect(NoTls).map_err(connect_error_code),
        TlsMode::Prefer | TlsMode::Require => {
            let tls = tls_connector(root_pem)?;
            config.connect(tls).map_err(connect_error_code)
        }
    }
}

fn tls_connector(root_pem: Option<&str>) -> Result<MakeTlsConnector, &'static str> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    roots.add_parsable_certificates(native.certs);
    if let Some(pem) = root_pem {
        let mut reader = Cursor::new(pem.as_bytes());
        let certificates = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "POSTGRES_TLS_ROOT")?;
        if certificates.is_empty() {
            return Err("POSTGRES_TLS_ROOT");
        }
        let (added, _) = roots.add_parsable_certificates(certificates);
        if added == 0 {
            return Err("POSTGRES_TLS_ROOT");
        }
    }
    if roots.is_empty() {
        return Err("POSTGRES_TLS_ROOTS");
    }
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(MakeTlsConnector::new(tokio_rustls::TlsConnector::from(
        Arc::new(config),
    )))
}

fn execute_sql(client: &mut Client, sql: &str, parameters: &[Data]) -> Data {
    if let Err(code) = validate_sql_and_parameters(sql, parameters) {
        return failure_response(code);
    }
    let statement = match client.prepare(sql) {
        Ok(statement) => statement,
        Err(error) => return postgres_failure(&error),
    };
    let values = match bound_parameters(&statement, parameters) {
        Ok(values) => values,
        Err(code) => return failure_response(code),
    };
    let references = parameter_references(&values);
    match client.execute(&statement, &references) {
        Ok(changed) => success_response(changed, native_metadata(client, Vec::new())),
        Err(error) => postgres_failure(&error),
    }
}

fn query_sql(client: &mut Client, sql: &str, parameters: &[Data]) -> Data {
    if let Err(code) = validate_sql_and_parameters(sql, parameters) {
        return failure_response(code);
    }
    let statement = match client.prepare(sql) {
        Ok(statement) => statement,
        Err(error) => return postgres_failure(&error),
    };
    let values = match bound_parameters(&statement, parameters) {
        Ok(values) => values,
        Err(code) => return failure_response(code),
    };
    let references = parameter_references(&values);
    match query_rows(client, &statement, &references) {
        Ok(output) => {
            let mut response = BTreeMap::new();
            response.insert("成功".into(), Data::Bool(true));
            response.insert(
                "列名".into(),
                Data::Array(output.columns.into_iter().map(Data::String).collect()),
            );
            response.insert("行".into(), Data::Array(output.rows));
            response.insert("影响行数".into(), Data::Integer(0));
            response.insert(
                "元数据".into(),
                Data::Map(native_metadata(client, output.metadata)),
            );
            Data::Map(response)
        }
        Err(QueryFailure::Database(error)) => postgres_failure(&error),
        Err(QueryFailure::Limit(code)) => failure_response(code),
    }
}

fn query_rows(
    client: &mut Client,
    statement: &Statement,
    parameters: &[&(dyn ToSql + Sync)],
) -> Result<QueryOutput, QueryFailure> {
    if statement.columns().len() > MAX_COLUMNS {
        return Err(QueryFailure::Limit("POSTGRES_COLUMN_LIMIT"));
    }
    let columns = statement
        .columns()
        .iter()
        .map(|column| column.name().to_owned())
        .collect::<Vec<_>>();
    if columns.iter().collect::<BTreeSet<_>>().len() != columns.len() {
        return Err(QueryFailure::Limit("POSTGRES_COLUMN_DUPLICATE"));
    }
    let metadata = statement
        .columns()
        .iter()
        .enumerate()
        .map(|(index, column)| column_metadata(index, column.name(), column.type_()))
        .collect::<Vec<_>>();
    let mut source = client.query_raw(statement, parameters.iter().copied())?;
    let mut rows = Vec::new();
    let mut bytes = 0_usize;
    while let Some(row) = source.next()? {
        if rows.len() >= MAX_ROWS {
            return Err(QueryFailure::Limit("POSTGRES_ROW_LIMIT"));
        }
        let mut result = BTreeMap::new();
        for (index, name) in columns.iter().enumerate() {
            let value = decode_column(&row, index)
                .map_err(|_| QueryFailure::Limit("POSTGRES_RESULT_TYPE"))?;
            bytes = bytes
                .saturating_add(name.len())
                .saturating_add(data_size(&value));
            if bytes > MAX_RESULT_BYTES {
                return Err(QueryFailure::Limit("POSTGRES_RESULT_LIMIT"));
            }
            result.insert(name.clone(), value);
        }
        rows.push(Data::Map(result));
    }
    Ok(QueryOutput {
        columns,
        rows,
        metadata,
    })
}

fn bound_parameters(
    statement: &Statement,
    parameters: &[Data],
) -> Result<Vec<BoundValue>, &'static str> {
    if statement.params().len() != parameters.len() {
        return Err("POSTGRES_PARAMETER_COUNT");
    }
    for (value, ty) in parameters.iter().zip(statement.params()) {
        validate_parameter(value, ty)?;
    }
    Ok(parameters.iter().cloned().map(BoundValue).collect())
}

fn parameter_references(values: &[BoundValue]) -> Vec<&(dyn ToSql + Sync)> {
    values
        .iter()
        .map(|value| value as &(dyn ToSql + Sync))
        .collect()
}

fn validate_parameter(value: &Data, ty: &Type) -> Result<(), &'static str> {
    if !parameter_type_supported(ty) {
        return Err("POSTGRES_PARAMETER_DATABASE_TYPE");
    }
    match value {
        Data::Nil => Ok(()),
        Data::Bool(_) if *ty == Type::BOOL => Ok(()),
        Data::Integer(value) => validate_integer(*value, ty),
        Data::Number(value) => validate_number(*value, ty),
        Data::String(value) => validate_string(value, ty),
        Data::Bytes(_) if *ty == Type::BYTEA => Ok(()),
        Data::Array(_) | Data::Map(_) if *ty == Type::JSON || *ty == Type::JSONB => {
            data_to_json(value)
                .map(|_| ())
                .map_err(|_| "POSTGRES_PARAMETER_TYPE")
        }
        Data::Array(values) => validate_array(values, ty),
        _ => Err("POSTGRES_PARAMETER_TYPE"),
    }
}

fn validate_integer(value: i64, ty: &Type) -> Result<(), &'static str> {
    match *ty {
        Type::INT2 => i16::try_from(value)
            .map(|_| ())
            .map_err(|_| "POSTGRES_PARAMETER_RANGE"),
        Type::INT4 => i32::try_from(value)
            .map(|_| ())
            .map_err(|_| "POSTGRES_PARAMETER_RANGE"),
        Type::INT8 | Type::NUMERIC => Ok(()),
        Type::OID => u32::try_from(value)
            .map(|_| ())
            .map_err(|_| "POSTGRES_PARAMETER_RANGE"),
        Type::FLOAT4 | Type::FLOAT8 if value.unsigned_abs() <= MAX_SAFE_INTEGER as u64 => Ok(()),
        Type::FLOAT4 | Type::FLOAT8 => Err("POSTGRES_PARAMETER_RANGE"),
        _ => Err("POSTGRES_PARAMETER_TYPE"),
    }
}

fn validate_number(value: f64, ty: &Type) -> Result<(), &'static str> {
    if !value.is_finite() {
        return Err("POSTGRES_PARAMETER_RANGE");
    }
    match *ty {
        Type::FLOAT4 if value.abs() <= f64::from(f32::MAX) => Ok(()),
        Type::FLOAT8 | Type::NUMERIC => Ok(()),
        Type::INT2
            if value.fract() == 0.0
                && value >= f64::from(i16::MIN)
                && value <= f64::from(i16::MAX) =>
        {
            Ok(())
        }
        Type::INT4
            if value.fract() == 0.0
                && value >= f64::from(i32::MIN)
                && value <= f64::from(i32::MAX) =>
        {
            Ok(())
        }
        Type::INT8 if value.fract() == 0.0 && value.abs() <= MAX_SAFE_INTEGER as f64 => Ok(()),
        Type::OID if value.fract() == 0.0 && value >= 0.0 && value <= f64::from(u32::MAX) => Ok(()),
        Type::FLOAT4 | Type::INT2 | Type::INT4 | Type::INT8 | Type::OID => {
            Err("POSTGRES_PARAMETER_RANGE")
        }
        _ => Err("POSTGRES_PARAMETER_TYPE"),
    }
}

fn validate_string(value: &str, ty: &Type) -> Result<(), &'static str> {
    if !valid_config_text(value) {
        return Err("POSTGRES_PARAMETER_TYPE");
    }
    let valid = if plain_text_type(ty) || matches!(ty.kind(), Kind::Enum(_)) {
        true
    } else if *ty == Type::NUMERIC {
        Decimal::from_str(value).is_ok()
    } else if *ty == Type::UUID {
        Uuid::parse_str(value).is_ok()
    } else if *ty == Type::DATE {
        NaiveDate::parse_from_str(value, "%Y-%m-%d").is_ok()
    } else if *ty == Type::TIME {
        NaiveTime::parse_from_str(value, "%H:%M:%S%.f").is_ok()
    } else if *ty == Type::TIMESTAMP {
        parse_timestamp(value).is_ok()
    } else if *ty == Type::TIMESTAMPTZ {
        DateTime::parse_from_rfc3339(value).is_ok()
    } else if *ty == Type::JSON || *ty == Type::JSONB {
        serde_json::from_str::<JsonValue>(value).is_ok()
    } else {
        false
    };
    valid.then_some(()).ok_or("POSTGRES_PARAMETER_TYPE")
}

fn validate_array(values: &[Data], ty: &Type) -> Result<(), &'static str> {
    let Kind::Array(element) = ty.kind() else {
        return Err("POSTGRES_PARAMETER_TYPE");
    };
    if values.len() > MAX_PARAMETERS {
        return Err("POSTGRES_PARAMETER_LIMIT");
    }
    if !array_element_supported(element) {
        return Err("POSTGRES_PARAMETER_DATABASE_TYPE");
    }
    for value in values {
        if matches!(value, Data::Nil) {
            continue;
        }
        match value {
            Data::Bool(_) if *element == Type::BOOL => {}
            Data::Integer(value) => validate_integer(*value, element)?,
            Data::Number(value) => validate_number(*value, element)?,
            Data::String(value) => validate_string(value, element)?,
            Data::Bytes(_) if *element == Type::BYTEA => {}
            Data::Array(_) | Data::Map(_) if *element == Type::JSON || *element == Type::JSONB => {
                data_to_json(value).map_err(|_| "POSTGRES_PARAMETER_TYPE")?;
            }
            _ => return Err("POSTGRES_PARAMETER_TYPE"),
        }
    }
    Ok(())
}

fn parameter_type_supported(ty: &Type) -> bool {
    integer_type(ty)
        || float_type(ty)
        || scalar_text_type(ty)
        || matches!(*ty, Type::BOOL | Type::BYTEA | Type::JSON | Type::JSONB)
        || matches!(ty.kind(), Kind::Array(element) if array_element_supported(element))
}

fn integer_type(ty: &Type) -> bool {
    matches!(*ty, Type::INT2 | Type::INT4 | Type::INT8 | Type::OID)
}

fn float_type(ty: &Type) -> bool {
    matches!(*ty, Type::FLOAT4 | Type::FLOAT8)
}

fn scalar_text_type(ty: &Type) -> bool {
    plain_text_type(ty)
        || matches!(
            *ty,
            Type::NUMERIC
                | Type::UUID
                | Type::DATE
                | Type::TIME
                | Type::TIMESTAMP
                | Type::TIMESTAMPTZ
                | Type::JSON
                | Type::JSONB
        )
        || matches!(ty.kind(), Kind::Enum(_))
}

fn plain_text_type(ty: &Type) -> bool {
    matches!(
        *ty,
        Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN
    )
}

fn array_element_supported(ty: &Type) -> bool {
    matches!(
        *ty,
        Type::BOOL
            | Type::INT2
            | Type::INT4
            | Type::INT8
            | Type::OID
            | Type::FLOAT4
            | Type::FLOAT8
            | Type::NUMERIC
            | Type::BYTEA
            | Type::UUID
            | Type::DATE
            | Type::TIME
            | Type::TIMESTAMP
            | Type::TIMESTAMPTZ
            | Type::JSON
            | Type::JSONB
    ) || plain_text_type(ty)
        || matches!(ty.kind(), Kind::Enum(_))
}

fn encode_parameter(
    value: &Data,
    ty: &Type,
    out: &mut BytesMut,
) -> Result<IsNull, Box<dyn Error + Sync + Send>> {
    if matches!(value, Data::Nil) {
        return Ok(IsNull::Yes);
    }
    match (value, ty) {
        (Data::Bool(value), ty) if *ty == Type::BOOL => value.to_sql(ty, out),
        (Data::Integer(value), ty) if *ty == Type::INT2 => i16::try_from(*value)?.to_sql(ty, out),
        (Data::Integer(value), ty) if *ty == Type::INT4 => i32::try_from(*value)?.to_sql(ty, out),
        (Data::Integer(value), ty) if *ty == Type::INT8 => value.to_sql(ty, out),
        (Data::Integer(value), ty) if *ty == Type::OID => u32::try_from(*value)?.to_sql(ty, out),
        (Data::Integer(value), ty) if *ty == Type::FLOAT4 => (*value as f32).to_sql(ty, out),
        (Data::Integer(value), ty) if *ty == Type::FLOAT8 => (*value as f64).to_sql(ty, out),
        (Data::Integer(value), ty) if *ty == Type::NUMERIC => Decimal::from(*value).to_sql(ty, out),
        (Data::Number(value), ty) if *ty == Type::FLOAT4 => (*value as f32).to_sql(ty, out),
        (Data::Number(value), ty) if *ty == Type::FLOAT8 => value.to_sql(ty, out),
        (Data::Number(value), ty) if *ty == Type::NUMERIC => {
            Decimal::from_str(&value.to_string())?.to_sql(ty, out)
        }
        (Data::Number(value), ty) if *ty == Type::INT2 && value.fract() == 0.0 => {
            i16::try_from(*value as i64)?.to_sql(ty, out)
        }
        (Data::Number(value), ty) if *ty == Type::INT4 && value.fract() == 0.0 => {
            i32::try_from(*value as i64)?.to_sql(ty, out)
        }
        (Data::Number(value), ty) if *ty == Type::INT8 && value.fract() == 0.0 => {
            (*value as i64).to_sql(ty, out)
        }
        (Data::String(value), ty) if *ty == Type::UUID => Uuid::parse_str(value)?.to_sql(ty, out),
        (Data::String(value), ty) if *ty == Type::DATE => {
            NaiveDate::parse_from_str(value, "%Y-%m-%d")?.to_sql(ty, out)
        }
        (Data::String(value), ty) if *ty == Type::TIME => {
            NaiveTime::parse_from_str(value, "%H:%M:%S%.f")?.to_sql(ty, out)
        }
        (Data::String(value), ty) if *ty == Type::TIMESTAMP => {
            parse_timestamp(value)?.to_sql(ty, out)
        }
        (Data::String(value), ty) if *ty == Type::TIMESTAMPTZ => {
            DateTime::parse_from_rfc3339(value)?
                .with_timezone(&Utc)
                .to_sql(ty, out)
        }
        (Data::String(value), ty) if *ty == Type::NUMERIC => {
            Decimal::from_str(value)?.to_sql(ty, out)
        }
        (Data::String(value), ty) if *ty == Type::JSON || *ty == Type::JSONB => {
            serde_json::from_str::<JsonValue>(value)?.to_sql(ty, out)
        }
        (Data::String(value), ty) if scalar_text_type(ty) => {
            out.extend_from_slice(value.as_bytes());
            Ok(IsNull::No)
        }
        (Data::Bytes(value), ty) if *ty == Type::BYTEA => value.to_sql(ty, out),
        (Data::Map(_) | Data::Array(_), ty) if *ty == Type::JSON || *ty == Type::JSONB => {
            data_to_json(value)?.to_sql(ty, out)
        }
        (Data::Array(values), ty) if matches!(ty.kind(), Kind::Array(_)) => {
            encode_array(values, ty, out)
        }
        _ => Err("unsupported PostgreSQL parameter type".into()),
    }
}

fn encode_array(
    values: &[Data],
    ty: &Type,
    out: &mut BytesMut,
) -> Result<IsNull, Box<dyn Error + Sync + Send>> {
    let Kind::Array(element) = ty.kind() else {
        return Err("not a PostgreSQL array".into());
    };
    if *element == Type::BOOL {
        return collect_array(values, |value| match value {
            Data::Bool(value) => Ok(Some(*value)),
            Data::Nil => Ok(None),
            _ => Err("invalid boolean array item".into()),
        })?
        .to_sql(ty, out);
    }
    if *element == Type::INT2 {
        return collect_array(values, |value| match value {
            Data::Integer(value) => Ok(Some(i16::try_from(*value)?)),
            Data::Nil => Ok(None),
            _ => Err("invalid int2 array item".into()),
        })?
        .to_sql(ty, out);
    }
    if *element == Type::INT4 {
        return collect_array(values, |value| match value {
            Data::Integer(value) => Ok(Some(i32::try_from(*value)?)),
            Data::Nil => Ok(None),
            _ => Err("invalid int4 array item".into()),
        })?
        .to_sql(ty, out);
    }
    if *element == Type::INT8 {
        return collect_array(values, |value| match value {
            Data::Integer(value) => Ok(Some(*value)),
            Data::Nil => Ok(None),
            _ => Err("invalid int8 array item".into()),
        })?
        .to_sql(ty, out);
    }
    if *element == Type::OID {
        return collect_array(values, |value| match value {
            Data::Integer(value) => Ok(Some(u32::try_from(*value)?)),
            Data::Nil => Ok(None),
            _ => Err("invalid OID array item".into()),
        })?
        .to_sql(ty, out);
    }
    if *element == Type::FLOAT4 {
        return collect_array(values, |value| {
            number_item(value).map(|value| value.map(|v| v as f32))
        })?
        .to_sql(ty, out);
    }
    if *element == Type::FLOAT8 {
        return collect_array(values, number_item)?.to_sql(ty, out);
    }
    if *element == Type::NUMERIC {
        return collect_array(values, |value| match value {
            Data::Integer(value) => Ok(Some(Decimal::from(*value))),
            Data::Number(value) => Ok(Some(Decimal::from_str(&value.to_string())?)),
            Data::String(value) => Ok(Some(Decimal::from_str(value)?)),
            Data::Nil => Ok(None),
            _ => Err("invalid numeric array item".into()),
        })?
        .to_sql(ty, out);
    }
    if *element == Type::BYTEA {
        return collect_array(values, |value| match value {
            Data::Bytes(value) => Ok(Some(value.clone())),
            Data::Nil => Ok(None),
            _ => Err("invalid bytea array item".into()),
        })?
        .to_sql(ty, out);
    }
    if *element == Type::UUID {
        return collect_array(values, |value| match value {
            Data::String(value) => Ok(Some(Uuid::parse_str(value)?)),
            Data::Nil => Ok(None),
            _ => Err("invalid UUID array item".into()),
        })?
        .to_sql(ty, out);
    }
    if *element == Type::DATE {
        return collect_array(values, |value| match value {
            Data::String(value) => Ok(Some(NaiveDate::parse_from_str(value, "%Y-%m-%d")?)),
            Data::Nil => Ok(None),
            _ => Err("invalid date array item".into()),
        })?
        .to_sql(ty, out);
    }
    if *element == Type::TIME {
        return collect_array(values, |value| match value {
            Data::String(value) => Ok(Some(NaiveTime::parse_from_str(value, "%H:%M:%S%.f")?)),
            Data::Nil => Ok(None),
            _ => Err("invalid time array item".into()),
        })?
        .to_sql(ty, out);
    }
    if *element == Type::TIMESTAMP {
        return collect_array(values, |value| match value {
            Data::String(value) => Ok(Some(parse_timestamp(value)?)),
            Data::Nil => Ok(None),
            _ => Err("invalid timestamp array item".into()),
        })?
        .to_sql(ty, out);
    }
    if *element == Type::TIMESTAMPTZ {
        return collect_array(values, |value| match value {
            Data::String(value) => Ok(Some(
                DateTime::parse_from_rfc3339(value)?.with_timezone(&Utc),
            )),
            Data::Nil => Ok(None),
            _ => Err("invalid timestamptz array item".into()),
        })?
        .to_sql(ty, out);
    }
    if *element == Type::JSON || *element == Type::JSONB {
        return collect_array(values, |value| match value {
            Data::Nil => Ok(None),
            value => Ok(Some(data_to_json(value)?)),
        })?
        .to_sql(ty, out);
    }
    if plain_text_type(element) || matches!(element.kind(), Kind::Enum(_)) {
        return collect_array(values, |value| match value {
            Data::String(value) => Ok(Some(value.clone())),
            Data::Nil => Ok(None),
            _ => Err("invalid text array item".into()),
        })?
        .to_sql(ty, out);
    }
    Err("unsupported PostgreSQL array element type".into())
}

fn collect_array<T, F>(
    values: &[Data],
    mut convert: F,
) -> Result<Vec<Option<T>>, Box<dyn Error + Sync + Send>>
where
    F: FnMut(&Data) -> Result<Option<T>, Box<dyn Error + Sync + Send>>,
{
    values.iter().map(&mut convert).collect()
}

fn number_item(value: &Data) -> Result<Option<f64>, Box<dyn Error + Sync + Send>> {
    match value {
        Data::Integer(value) => Ok(Some(*value as f64)),
        Data::Number(value) if value.is_finite() => Ok(Some(*value)),
        Data::Nil => Ok(None),
        _ => Err("invalid numeric array item".into()),
    }
}

fn parse_timestamp(value: &str) -> Result<NaiveDateTime, chrono::ParseError> {
    NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f")
        .or_else(|_| NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S%.f"))
}

fn decode_column(row: &Row, index: usize) -> Result<Data, PgError> {
    let ty = row.columns()[index].type_();
    if *ty == Type::BOOL {
        row.try_get::<_, Option<bool>>(index)
            .map(|value| value.map_or(Data::Nil, Data::Bool))
    } else if *ty == Type::INT2 {
        row.try_get::<_, Option<i16>>(index)
            .map(|value| value.map_or(Data::Nil, |value| Data::Integer(i64::from(value))))
    } else if *ty == Type::INT4 {
        row.try_get::<_, Option<i32>>(index)
            .map(|value| value.map_or(Data::Nil, |value| Data::Integer(i64::from(value))))
    } else if *ty == Type::INT8 {
        row.try_get::<_, Option<i64>>(index)
            .map(|value| value.map_or(Data::Nil, safe_integer))
    } else if *ty == Type::OID {
        row.try_get::<_, Option<u32>>(index)
            .map(|value| value.map_or(Data::Nil, |value| Data::Integer(i64::from(value))))
    } else if *ty == Type::FLOAT4 {
        row.try_get::<_, Option<f32>>(index)
            .map(|value| value.map_or(Data::Nil, |value| safe_float(f64::from(value))))
    } else if *ty == Type::FLOAT8 {
        row.try_get::<_, Option<f64>>(index)
            .map(|value| value.map_or(Data::Nil, safe_float))
    } else if *ty == Type::NUMERIC {
        row.try_get::<_, Option<Decimal>>(index)
            .map(|value| value.map_or(Data::Nil, |value| Data::String(value.to_string())))
    } else if *ty == Type::BYTEA {
        row.try_get::<_, Option<Vec<u8>>>(index)
            .map(|value| value.map_or(Data::Nil, Data::Bytes))
    } else if *ty == Type::UUID {
        row.try_get::<_, Option<Uuid>>(index)
            .map(|value| value.map_or(Data::Nil, |value| Data::String(value.to_string())))
    } else if *ty == Type::JSON || *ty == Type::JSONB {
        row.try_get::<_, Option<JsonValue>>(index)
            .map(|value| value.map_or(Data::Nil, json_to_data))
    } else if *ty == Type::DATE {
        row.try_get::<_, Option<NaiveDate>>(index)
            .map(|value| value.map_or(Data::Nil, |value| Data::String(value.to_string())))
    } else if *ty == Type::TIME {
        row.try_get::<_, Option<NaiveTime>>(index)
            .map(|value| value.map_or(Data::Nil, |value| Data::String(value.to_string())))
    } else if *ty == Type::TIMESTAMP {
        row.try_get::<_, Option<NaiveDateTime>>(index).map(|value| {
            value.map_or(Data::Nil, |value| {
                Data::String(value.format("%Y-%m-%dT%H:%M:%S%.f").to_string())
            })
        })
    } else if *ty == Type::TIMESTAMPTZ {
        row.try_get::<_, Option<DateTime<Utc>>>(index).map(|value| {
            value.map_or(Data::Nil, |value| {
                Data::String(value.to_rfc3339_opts(SecondsFormat::Micros, true))
            })
        })
    } else if matches!(ty.kind(), Kind::Array(_)) {
        decode_array(row, index, ty)
    } else {
        row.try_get::<_, Option<RawValue>>(index)
            .map(|value| value.map_or(Data::Nil, raw_to_data))
    }
}

fn decode_array(row: &Row, index: usize, ty: &Type) -> Result<Data, PgError> {
    let Kind::Array(element) = ty.kind() else {
        unreachable!();
    };
    macro_rules! array {
        ($type:ty, $convert:expr) => {{
            row.try_get::<_, Option<Vec<Option<$type>>>>(index)
                .map(|values| {
                    values.map_or(Data::Nil, |values| {
                        Data::Array(
                            values
                                .into_iter()
                                .map(|value| value.map_or(Data::Nil, $convert))
                                .collect(),
                        )
                    })
                })
        }};
    }
    if *element == Type::BOOL {
        array!(bool, Data::Bool)
    } else if *element == Type::INT2 {
        array!(i16, |value| Data::Integer(i64::from(value)))
    } else if *element == Type::INT4 {
        array!(i32, |value| Data::Integer(i64::from(value)))
    } else if *element == Type::INT8 {
        array!(i64, safe_integer)
    } else if *element == Type::OID {
        array!(u32, |value| Data::Integer(i64::from(value)))
    } else if *element == Type::FLOAT4 {
        array!(f32, |value| safe_float(f64::from(value)))
    } else if *element == Type::FLOAT8 {
        array!(f64, safe_float)
    } else if *element == Type::NUMERIC {
        array!(Decimal, |value| Data::String(value.to_string()))
    } else if *element == Type::BYTEA {
        array!(Vec<u8>, Data::Bytes)
    } else if *element == Type::UUID {
        array!(Uuid, |value| Data::String(value.to_string()))
    } else if *element == Type::DATE {
        array!(NaiveDate, |value| Data::String(value.to_string()))
    } else if *element == Type::TIME {
        array!(NaiveTime, |value| Data::String(value.to_string()))
    } else if *element == Type::TIMESTAMP {
        array!(NaiveDateTime, |value| Data::String(
            value.format("%Y-%m-%dT%H:%M:%S%.f").to_string()
        ))
    } else if *element == Type::TIMESTAMPTZ {
        array!(DateTime<Utc>, |value| Data::String(
            value.to_rfc3339_opts(SecondsFormat::Micros, true)
        ))
    } else if *element == Type::JSON || *element == Type::JSONB {
        array!(JsonValue, json_to_data)
    } else {
        array!(RawValue, raw_to_data)
    }
}

fn raw_to_data(value: RawValue) -> Data {
    match String::from_utf8(value.0) {
        Ok(value) => Data::String(value),
        Err(error) => Data::Bytes(error.into_bytes()),
    }
}

fn data_to_json(value: &Data) -> Result<JsonValue, Box<dyn Error + Sync + Send>> {
    Ok(match value {
        Data::Nil => JsonValue::Null,
        Data::Bool(value) => JsonValue::Bool(*value),
        Data::Integer(value) => JsonValue::Number((*value).into()),
        Data::Number(value) => serde_json::Number::from_f64(*value)
            .map(JsonValue::Number)
            .ok_or("non-finite JSON number")?,
        Data::String(value) => JsonValue::String(value.clone()),
        Data::Array(values) => JsonValue::Array(
            values
                .iter()
                .map(data_to_json)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        Data::Map(values) => JsonValue::Object(
            values
                .iter()
                .map(|(key, value)| Ok((key.clone(), data_to_json(value)?)))
                .collect::<Result<_, Box<dyn Error + Sync + Send>>>()?,
        ),
        Data::Bytes(_) | Data::Resource(_) => return Err("unsupported JSON value".into()),
    })
}

fn json_to_data(value: JsonValue) -> Data {
    match value {
        JsonValue::Null => Data::Nil,
        JsonValue::Bool(value) => Data::Bool(value),
        JsonValue::Number(value) => value
            .as_i64()
            .map(safe_integer)
            .or_else(|| value.as_f64().map(Data::Number))
            .unwrap_or_else(|| Data::String(value.to_string())),
        JsonValue::String(value) => Data::String(value),
        JsonValue::Array(values) => Data::Array(values.into_iter().map(json_to_data).collect()),
        JsonValue::Object(values) => Data::Map(
            values
                .into_iter()
                .map(|(key, value)| (key, json_to_data(value)))
                .collect(),
        ),
    }
}

fn information(resource: &mut ConnectionResource) -> Data {
    let Some(client) = resource.client.as_mut() else {
        return failure_response("POSTGRES_CONNECTION_CLOSED");
    };
    let mut info = native_metadata(client, Vec::new());
    info.insert(
        "PostgreSQL版本".into(),
        Data::String(resource.server_version.clone()),
    );
    info.insert("TLS模式".into(), Data::String(resource.tls_mode.clone()));
    info.insert("已关闭".into(), Data::Bool(client.is_closed()));
    if let Ok(row) = client.query_one(
        "SELECT current_schema(), current_setting('transaction_read_only'), current_setting('server_version_num')",
        &[],
    ) {
        info.insert(
            "当前Schema".into(),
            row.try_get::<_, Option<String>>(0)
                .ok()
                .flatten()
                .map_or(Data::Nil, Data::String),
        );
        info.insert(
            "事务只读".into(),
            Data::Bool(row.try_get::<_, String>(1).is_ok_and(|value| value == "on")),
        );
        info.insert(
            "服务版本号".into(),
            row.try_get::<_, String>(2)
                .ok()
                .and_then(|value| value.parse::<i64>().ok())
                .map_or(Data::Nil, Data::Integer),
        );
    }
    Data::Map(info)
}

fn native_metadata(client: &Client, columns: Vec<Data>) -> BTreeMap<String, Data> {
    let mut metadata = BTreeMap::new();
    metadata.insert("后端".into(), Data::String("native-postgres".into()));
    metadata.insert("自动提交".into(), Data::Bool(true));
    metadata.insert("连接关闭".into(), Data::Bool(client.is_closed()));
    metadata.insert("列元数据".into(), Data::Array(columns));
    metadata
}

fn column_metadata(index: usize, name: &str, ty: &Type) -> Data {
    let mut value = BTreeMap::new();
    value.insert("名称".into(), Data::String(name.to_owned()));
    value.insert("序号".into(), Data::Integer(index as i64));
    value.insert("类型".into(), Data::String(yankux_type(ty).into()));
    value.insert("数据库类型".into(), Data::String(ty.name().to_owned()));
    value.insert("可空".into(), Data::Bool(true));
    value.insert("OID".into(), Data::Integer(i64::from(ty.oid())));
    Data::Map(value)
}

fn yankux_type(ty: &Type) -> &'static str {
    if *ty == Type::BOOL {
        "布尔"
    } else if integer_type(ty) || *ty == Type::OID {
        "整数"
    } else if float_type(ty) || *ty == Type::NUMERIC {
        "小数"
    } else if *ty == Type::BYTEA {
        "字节"
    } else if *ty == Type::JSON || *ty == Type::JSONB {
        "言据"
    } else if matches!(ty.kind(), Kind::Array(_)) {
        "列"
    } else {
        "文字"
    }
}

fn success_response(changed: u64, metadata: BTreeMap<String, Data>) -> Data {
    let mut response = BTreeMap::new();
    response.insert("成功".into(), Data::Bool(true));
    response.insert("行".into(), Data::Array(Vec::new()));
    response.insert("影响行数".into(), safe_integer_u64(changed));
    response.insert("末插入号".into(), Data::Nil);
    response.insert("元数据".into(), Data::Map(metadata));
    Data::Map(response)
}

fn failure_response(code: &str) -> Data {
    let mut response = BTreeMap::new();
    response.insert("成功".into(), Data::Bool(false));
    response.insert("代码".into(), Data::String(code.to_owned()));
    response.insert(
        "消息".into(),
        Data::String("PostgreSQL 数据库操作失败".into()),
    );
    response.insert("行".into(), Data::Array(Vec::new()));
    response.insert("影响行数".into(), Data::Integer(0));
    Data::Map(response)
}

fn postgres_failure(error: &PgError) -> Data {
    let code = error
        .as_db_error()
        .map(|error| sqlstate_code(error.code()))
        .unwrap_or("POSTGRES_CONNECTION");
    let mut response = match failure_response(code) {
        Data::Map(response) => response,
        _ => unreachable!(),
    };
    if let Some(error) = error.as_db_error() {
        response.insert(
            "SQLSTATE".into(),
            Data::String(error.code().code().to_owned()),
        );
    }
    Data::Map(response)
}

fn sqlstate_code(code: &SqlState) -> &'static str {
    match code.code() {
        "23505" => "UNIQUE",
        "23503" => "FOREIGN_KEY",
        "23502" => "NOT_NULL",
        "23514" => "CHECK",
        "40001" => "SERIALIZATION",
        "40P01" => "DEADLOCK",
        "57014" => "CANCELLED",
        value if value.starts_with("08") => "CONNECTION",
        value if value.starts_with("28") => "AUTHENTICATION",
        value if value.starts_with("23") => "CONSTRAINT",
        value if value.starts_with("42") => "SQL",
        _ => "POSTGRES_ERROR",
    }
}

fn connect_error_code(error: PgError) -> &'static str {
    error
        .as_db_error()
        .map(|error| sqlstate_code(error.code()))
        .unwrap_or("POSTGRES_CONNECT")
}

fn validate_sql_and_parameters(sql: &str, parameters: &[Data]) -> Result<(), &'static str> {
    if sql.trim().is_empty() {
        return Err("POSTGRES_SQL_EMPTY");
    }
    if sql.len() > MAX_SQL_BYTES || sql.as_bytes().contains(&0) {
        return Err("POSTGRES_SQL_LIMIT");
    }
    if parameters.len() > MAX_PARAMETERS {
        return Err("POSTGRES_PARAMETER_LIMIT");
    }
    Ok(())
}

fn safe_integer(value: i64) -> Data {
    if value.unsigned_abs() <= MAX_SAFE_INTEGER as u64 {
        Data::Integer(value)
    } else {
        Data::String(value.to_string())
    }
}

fn safe_integer_u64(value: u64) -> Data {
    if value <= MAX_SAFE_INTEGER as u64 {
        Data::Integer(value as i64)
    } else {
        Data::String(value.to_string())
    }
}

fn safe_float(value: f64) -> Data {
    if value.is_finite() {
        Data::Number(value)
    } else if value.is_nan() {
        Data::String("NaN".into())
    } else if value.is_sign_positive() {
        Data::String("Infinity".into())
    } else {
        Data::String("-Infinity".into())
    }
}

fn parameters(value: &Data) -> Result<&[Data], &'static str> {
    value.as_array().ok_or("POSTGRES_ARGUMENT_TYPE")
}

fn require_count(arguments: &[Data], expected: usize) -> Result<(), &'static str> {
    (arguments.len() == expected)
        .then_some(())
        .ok_or("POSTGRES_ARGUMENT_COUNT")
}

fn text(value: &Data) -> Result<&str, &'static str> {
    value.as_text().ok_or("POSTGRES_ARGUMENT_TYPE")
}

fn map(value: &Data) -> Result<&BTreeMap<String, Data>, &'static str> {
    value.as_map().ok_or("POSTGRES_ARGUMENT_TYPE")
}

fn optional_integer(
    values: &BTreeMap<String, Data>,
    key: &str,
    default: i64,
    minimum: i64,
    maximum: i64,
) -> Result<i64, &'static str> {
    let value = match values.get(key) {
        None => default,
        Some(value) => value.as_integer().ok_or("POSTGRES_OPEN_CONFIG")?,
    };
    if !(minimum..=maximum).contains(&value) {
        return Err("POSTGRES_OPEN_CONFIG");
    }
    Ok(value)
}

fn optional_text<'a>(
    values: &'a BTreeMap<String, Data>,
    key: &str,
    default: &'a str,
) -> Result<&'a str, &'static str> {
    match values.get(key) {
        None => Ok(default),
        Some(value) => value.as_text().ok_or("POSTGRES_OPEN_CONFIG"),
    }
}

fn required_text<'a>(
    values: &'a BTreeMap<String, Data>,
    key: &str,
    maximum: usize,
) -> Result<&'a str, &'static str> {
    let value = values
        .get(key)
        .and_then(Data::as_text)
        .ok_or("POSTGRES_OPEN_CONFIG")?;
    if value.trim().is_empty() || value.len() > maximum || !valid_config_text(value) {
        return Err("POSTGRES_OPEN_CONFIG");
    }
    Ok(value)
}

fn valid_config_text(value: &str) -> bool {
    !value.as_bytes().contains(&0)
}

unsafe fn connection<'a>(
    arguments: &[Data],
    host: HostApi,
) -> Result<&'a mut Client, &'static str> {
    let resource = unsafe { connection_resource(arguments, host) }?;
    resource.client.as_mut().ok_or("POSTGRES_CONNECTION_CLOSED")
}

unsafe fn connection_resource<'a>(
    arguments: &[Data],
    host: HostApi,
) -> Result<&'a mut ConnectionResource, &'static str> {
    let Data::Resource(handle) = arguments.first().ok_or("POSTGRES_ARGUMENT_COUNT")? else {
        return Err("POSTGRES_ARGUMENT_TYPE");
    };
    let getter = host.0.resource_get.ok_or("POSTGRES_HOST_RESOURCE")?;
    let mut raw = std::ptr::null_mut();
    if unsafe { getter(host.0.context, *handle, &mut raw) } != abi::OK || raw.is_null() {
        return Err("POSTGRES_CONNECTION_CLOSED");
    }
    let resource = unsafe { &mut *raw.cast::<ConnectionResource>() };
    if resource.magic != CONNECTION_MAGIC {
        return Err("POSTGRES_RESOURCE_TYPE");
    }
    Ok(resource)
}

fn data_size(value: &Data) -> usize {
    match value {
        Data::Nil | Data::Bool(_) | Data::Integer(_) | Data::Number(_) | Data::Resource(_) => 8,
        Data::String(value) => value.len(),
        Data::Bytes(value) => value.len(),
        Data::Array(values) => values.iter().map(data_size).sum(),
        Data::Map(values) => values
            .iter()
            .map(|(key, value)| key.len().saturating_add(data_size(value)))
            .sum(),
    }
}

pub unsafe extern "C" fn drop_connection(resource: *mut c_void) {
    if !resource.is_null() {
        let mut resource = unsafe { Box::from_raw(resource.cast::<ConnectionResource>()) };
        resource.magic = 0;
        resource.client.take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_identity_fields() {
        let values = BTreeMap::new();
        assert_eq!(
            parse_open_settings(&values).err(),
            Some("POSTGRES_OPEN_CONFIG")
        );
    }

    #[test]
    fn parses_safe_connection_configuration() {
        let mut values = BTreeMap::new();
        values.insert("用户".into(), Data::String("service".into()));
        values.insert("数据库".into(), Data::String("app".into()));
        values.insert("TLS".into(), Data::String("禁用".into()));
        let settings = parse_open_settings(&values).unwrap();
        assert_eq!(settings.tls_mode, TlsMode::Disable);
        assert_eq!(settings.tls_label, "禁用");
    }

    #[test]
    fn preserves_connection_string_fields_and_secure_tls_default() {
        let mut values = BTreeMap::new();
        values.insert(
            "地址".into(),
            Data::String("postgresql://service:secret@db.example:5544/app".into()),
        );
        let settings = parse_open_settings(&values).unwrap();
        assert_eq!(settings.config.get_user(), Some("service"));
        assert_eq!(settings.config.get_dbname(), Some("app"));
        assert_eq!(settings.config.get_ports(), &[5544]);
        assert!(format!("{:?}", settings.config.get_hosts()).contains("db.example"));
        assert_eq!(settings.tls_mode, TlsMode::Require);
        assert_eq!(settings.tls_label, "验证完整");
    }

    #[test]
    fn encodes_json_without_losing_structure() {
        let mut source = BTreeMap::new();
        source.insert("等级".into(), Data::Integer(10));
        source.insert("启用".into(), Data::Bool(true));
        let encoded = data_to_json(&Data::Map(source.clone())).unwrap();
        assert_eq!(json_to_data(encoded), Data::Map(source));
    }

    #[test]
    fn binds_integer_using_server_type() {
        let value = BoundValue(Data::Integer(42));
        let mut output = BytesMut::new();
        value.to_sql_checked(&Type::INT4, &mut output).unwrap();
        assert_eq!(output.as_ref(), 42_i32.to_be_bytes());
    }

    #[test]
    fn binds_nullable_integer_array_using_server_type() {
        let value = BoundValue(Data::Array(vec![
            Data::Integer(1),
            Data::Nil,
            Data::Integer(3),
        ]));
        validate_parameter(&value.0, &Type::INT4_ARRAY).unwrap();
        let mut output = BytesMut::new();
        value
            .to_sql_checked(&Type::INT4_ARRAY, &mut output)
            .unwrap();
        assert!(!output.is_empty());
    }

    #[test]
    fn rejects_invalid_parameters_before_network_io() {
        assert_eq!(
            validate_parameter(&Data::Integer(32_768), &Type::INT2),
            Err("POSTGRES_PARAMETER_RANGE")
        );
        assert_eq!(
            validate_parameter(&Data::Number(1.5), &Type::INT4),
            Err("POSTGRES_PARAMETER_RANGE")
        );
        assert_eq!(
            validate_parameter(&Data::String("not-json".into()), &Type::JSONB),
            Err("POSTGRES_PARAMETER_TYPE")
        );
        assert_eq!(
            validate_parameter(&Data::String("not-a-uuid".into()), &Type::UUID),
            Err("POSTGRES_PARAMETER_TYPE")
        );
    }

    #[test]
    fn maps_stable_sqlstate_categories() {
        assert_eq!(sqlstate_code(&SqlState::UNIQUE_VIOLATION), "UNIQUE");
        assert_eq!(
            sqlstate_code(&SqlState::FOREIGN_KEY_VIOLATION),
            "FOREIGN_KEY"
        );
        assert_eq!(
            sqlstate_code(&SqlState::T_R_SERIALIZATION_FAILURE),
            "SERIALIZATION"
        );
    }

    #[test]
    fn preserves_large_integers_as_text() {
        assert_eq!(safe_integer(i64::MAX), Data::String(i64::MAX.to_string()));
        assert_eq!(safe_integer(42), Data::Integer(42));
    }
}
