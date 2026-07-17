use crate::abi::{self, DropResource, NativeHost};
use crate::data::Data;
use bytes::BytesMut;
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, SecondsFormat, Utc};
use postgres::config::SslMode;
use postgres::error::SqlState;
use postgres::fallible_iterator::FallibleIterator;
use postgres::types::{FromSql, IsNull, Kind, ToSql, Type, to_sql_checked};
use postgres::{CancelToken, Client, Config, Error as PgError, NoTls, Row, Statement};
use postgres_rustls::MakeTlsConnector;
use rust_decimal::Decimal;
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ffi::c_void;
use std::io::Cursor;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use uuid::Uuid;

const CONNECTION_MAGIC: u64 = 0x5941_4e58_5550_4753;
const STATEMENT_MAGIC: u64 = 0x5941_4e58_5550_4754;
const CANCELLATION_MAGIC: u64 = 0x5941_4e58_5550_4755;
const MAX_SQL_BYTES: usize = 1024 * 1024;
const MAX_PARAMETERS: usize = 65_535;
const MAX_ROWS: usize = 100_000;
const MAX_COLUMNS: usize = 1024;
const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 16 * 1024;
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

pub static CONNECTION_TYPE: &[u8] = b"yanxu.postgres.connection";
pub static STATEMENT_TYPE: &[u8] = b"yanxu.postgres.statement";
pub static CANCELLATION_TYPE: &[u8] = b"yanxu.postgres.cancellation";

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
    Begin = 6,
    Commit = 7,
    Rollback = 8,
    Savepoint = 9,
    RollbackTo = 10,
    Release = 11,
    Prepare = 12,
    StatementExecute = 13,
    StatementQuery = 14,
    StatementInformation = 15,
    Cancel = 16,
    Ping = 17,
    Schemas = 18,
    Tables = 19,
    TableStructure = 20,
    CancellationHandle = 21,
}

impl Operation {
    pub fn from_context(context: *mut c_void) -> Option<Self> {
        match context as usize {
            1 => Some(Self::Open),
            2 => Some(Self::Execute),
            3 => Some(Self::Query),
            4 => Some(Self::Information),
            5 => Some(Self::Close),
            6 => Some(Self::Begin),
            7 => Some(Self::Commit),
            8 => Some(Self::Rollback),
            9 => Some(Self::Savepoint),
            10 => Some(Self::RollbackTo),
            11 => Some(Self::Release),
            12 => Some(Self::Prepare),
            13 => Some(Self::StatementExecute),
            14 => Some(Self::StatementQuery),
            15 => Some(Self::StatementInformation),
            16 => Some(Self::Cancel),
            17 => Some(Self::Ping),
            18 => Some(Self::Schemas),
            19 => Some(Self::Tables),
            20 => Some(Self::TableStructure),
            21 => Some(Self::CancellationHandle),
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
    fn new<T>(
        resource: Box<T>,
        type_name: &'static [u8],
        parent: u64,
        drop_resource: DropResource,
    ) -> Self {
        Self {
            resource: Box::into_raw(resource).cast::<c_void>(),
            type_name,
            parent,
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
    cancel_settings: CancelSettings,
    operation_control: Arc<OperationControl>,
    server_version: String,
    transaction_active: bool,
}

pub struct StatementResource {
    magic: u64,
    statement: Statement,
    sql: String,
    parent_connection: u64,
}

pub struct CancellationResource {
    magic: u64,
    token: CancelToken,
    settings: CancelSettings,
    operation_control: Arc<OperationControl>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CancelStatus {
    None,
    Sending,
    Sent,
    Failed(&'static str),
}

struct OperationState {
    active: bool,
    request_id: Option<String>,
    cancel_status: CancelStatus,
}

struct OperationControl {
    state: Mutex<OperationState>,
    changed: Condvar,
}

impl OperationControl {
    fn new() -> Self {
        Self {
            state: Mutex::new(OperationState {
                active: false,
                request_id: None,
                cancel_status: CancelStatus::None,
            }),
            changed: Condvar::new(),
        }
    }

    fn begin(&self, request_id: Option<&str>) -> Result<(), &'static str> {
        let mut state = self.state.lock().map_err(|_| "POSTGRES_CANCEL_STATE")?;
        if state.active {
            return Err("POSTGRES_CONNECTION_BUSY");
        }
        state.active = true;
        state.request_id = request_id.map(str::to_owned);
        state.cancel_status = CancelStatus::None;
        self.changed.notify_all();
        Ok(())
    }

    fn finish(&self) -> Result<CancelStatus, &'static str> {
        let mut state = self.state.lock().map_err(|_| "POSTGRES_CANCEL_STATE")?;
        while state.cancel_status == CancelStatus::Sending {
            state = self
                .changed
                .wait(state)
                .map_err(|_| "POSTGRES_CANCEL_STATE")?;
        }
        let status = state.cancel_status;
        state.active = false;
        state.request_id = None;
        state.cancel_status = CancelStatus::None;
        self.changed.notify_all();
        Ok(status)
    }

    fn request_cancel(
        &self,
        request_id: Option<&str>,
        token: &CancelToken,
        settings: &CancelSettings,
    ) -> Result<bool, &'static str> {
        self.request_cancel_with(request_id, || send_cancel(token, settings))
    }

    fn request_cancel_with<F>(
        &self,
        request_id: Option<&str>,
        send: F,
    ) -> Result<bool, &'static str>
    where
        F: FnOnce() -> Result<(), &'static str>,
    {
        {
            let mut state = self.state.lock().map_err(|_| "POSTGRES_CANCEL_STATE")?;
            loop {
                if !state.active {
                    return Ok(false);
                }
                if let Some(request_id) = request_id
                    && state.request_id.as_deref() != Some(request_id)
                {
                    return Err("POSTGRES_CANCEL_REQUEST");
                }
                match state.cancel_status {
                    CancelStatus::Sending => {
                        state = self
                            .changed
                            .wait(state)
                            .map_err(|_| "POSTGRES_CANCEL_STATE")?;
                    }
                    CancelStatus::Sent => return Ok(true),
                    CancelStatus::Failed(code) => return Err(code),
                    CancelStatus::None => {
                        state.cancel_status = CancelStatus::Sending;
                        break;
                    }
                }
            }
        }

        let result = send();
        let mut state = self.state.lock().map_err(|_| "POSTGRES_CANCEL_STATE")?;
        state.cancel_status = match result {
            Ok(()) => CancelStatus::Sent,
            Err(code) => CancelStatus::Failed(code),
        };
        self.changed.notify_all();
        result.map(|_| true)
    }

    #[cfg(test)]
    fn active_request_is(&self, request_id: &str) -> bool {
        self.state
            .lock()
            .map(|state| state.active && state.request_id.as_deref() == Some(request_id))
            .unwrap_or(false)
    }
}

struct OpenSettings {
    config: Config,
    tls_mode: TlsMode,
    tls_label: String,
    root_pem: Option<String>,
}

#[derive(Default)]
struct OperationOptions {
    timeout: Option<u64>,
    request_id: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TlsMode {
    Disable,
    Prefer,
    Require,
}

#[derive(Clone)]
struct CancelSettings {
    mode: TlsMode,
    root_pem: Option<String>,
}

struct QueryOutput {
    columns: Vec<String>,
    rows: Vec<Data>,
    metadata: Vec<Data>,
}

enum NativeFailure {
    Database(PgError),
    Code(&'static str),
}

impl From<PgError> for NativeFailure {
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
            require_range(arguments, 3, 4)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            let sql = text(&arguments[1])?;
            let parameters = parameters(&arguments[2])?;
            let options = operation_options(arguments.get(3))?;
            let value = if matches!(operation, Operation::Query) {
                query_sql(
                    resource,
                    sql,
                    parameters,
                    options.timeout,
                    options.request_id.as_deref(),
                )
            } else {
                execute_sql(
                    resource,
                    sql,
                    parameters,
                    options.timeout,
                    options.request_id.as_deref(),
                )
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
            resource.transaction_active = false;
            Ok(Output::Value(success_response(0, BTreeMap::new())))
        }
        Operation::Begin => {
            require_count(arguments, 2)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(begin_transaction(
                resource,
                map(&arguments[1])?,
            )))
        }
        Operation::Commit | Operation::Rollback => {
            require_count(arguments, 1)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(finish_transaction(resource, operation)))
        }
        Operation::Savepoint | Operation::RollbackTo | Operation::Release => {
            require_count(arguments, 2)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(savepoint_control(
                resource,
                operation,
                text(&arguments[1])?,
            )))
        }
        Operation::Prepare => {
            require_range(arguments, 2, 3)?;
            let (handle, resource) = unsafe { connection_resource_with_handle(arguments, host) }?;
            let sql = text(&arguments[1])?;
            let timeout = timeout_argument(arguments.get(2))?;
            prepare_statement(resource, handle, sql, timeout).map(Output::Resource)
        }
        Operation::StatementExecute | Operation::StatementQuery => {
            require_range(arguments, 2, 3)?;
            let (statement, resource) = unsafe { prepared_context(arguments, host) }?;
            let parameters = parameters(&arguments[1])?;
            let options = operation_options(arguments.get(2))?;
            let value = if matches!(operation, Operation::StatementQuery) {
                query_prepared(
                    resource,
                    statement,
                    parameters,
                    options.timeout,
                    options.request_id.as_deref(),
                )
            } else {
                execute_prepared(
                    resource,
                    statement,
                    parameters,
                    options.timeout,
                    options.request_id.as_deref(),
                )
            };
            Ok(Output::Value(value))
        }
        Operation::StatementInformation => {
            require_count(arguments, 1)?;
            let statement = unsafe { statement_resource(arguments, host) }?;
            Ok(Output::Value(statement_information(statement)))
        }
        Operation::Cancel => {
            require_count(arguments, 2)?;
            let resource = unsafe { cancellation_resource(arguments, host) }?;
            Ok(Output::Value(cancel_request(
                resource,
                request_id(&arguments[1])?,
            )))
        }
        Operation::Ping => {
            require_count(arguments, 1)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(ping(resource)))
        }
        Operation::Schemas => {
            require_count(arguments, 1)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(schema_list(resource)))
        }
        Operation::Tables => {
            require_range(arguments, 1, 2)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            let schema = match arguments.get(1) {
                None | Some(Data::Nil) => None,
                Some(value) => Some(text(value)?),
            };
            Ok(Output::Value(table_list(resource, schema)))
        }
        Operation::TableStructure => {
            require_count(arguments, 3)?;
            let resource = unsafe { connection_resource(arguments, host) }?;
            Ok(Output::Value(table_structure(
                resource,
                text(&arguments[1])?,
                text(&arguments[2])?,
            )))
        }
        Operation::CancellationHandle => {
            require_count(arguments, 1)?;
            let (handle, resource) = unsafe { connection_resource_with_handle(arguments, host) }?;
            cancellation_handle(resource, handle).map(Output::Resource)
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
        cancel_settings: CancelSettings {
            mode: settings.tls_mode,
            root_pem: settings.root_pem,
        },
        operation_control: Arc::new(OperationControl::new()),
        server_version,
        transaction_active: false,
    };
    Ok(ResourceOutput::new(
        Box::new(resource),
        CONNECTION_TYPE,
        0,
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
        TlsMode::Disable => config
            .connect(NoTls)
            .map_err(|error| connect_error_code(error, false)),
        TlsMode::Prefer => {
            let tls = tls_connector(root_pem)?;
            config
                .connect(tls)
                .map_err(|error| connect_error_code(error, false))
        }
        TlsMode::Require => {
            let tls = tls_connector(root_pem)?;
            config
                .connect(tls)
                .map_err(|error| connect_error_code(error, true))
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

fn run_operation<T, F>(
    resource: &mut ConnectionResource,
    timeout: Option<u64>,
    request_id: Option<&str>,
    operation: F,
) -> Result<T, NativeFailure>
where
    T: Send,
    F: FnOnce(&mut Client) -> Result<T, NativeFailure>,
{
    if resource.client.is_none() {
        return Err(NativeFailure::Code("POSTGRES_CONNECTION_CLOSED"));
    }
    let operation_control = Arc::clone(&resource.operation_control);
    operation_control
        .begin(request_id)
        .map_err(NativeFailure::Code)?;
    let settings = resource.cancel_settings.clone();
    let fired = Arc::new(AtomicBool::new(false));
    let (finished, timer) = timeout.map_or((None, None), |timeout| {
        let token = resource.client.as_ref().unwrap().cancel_token();
        let fired_for_thread = Arc::clone(&fired);
        let control_for_thread = Arc::clone(&operation_control);
        let (finished, receiver) = mpsc::channel();
        let timer = thread::spawn(move || {
            if matches!(
                receiver.recv_timeout(Duration::from_millis(timeout)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                fired_for_thread.store(true, Ordering::Release);
                let _ = control_for_thread.request_cancel(None, &token, &settings);
            }
        });
        (Some(finished), Some(timer))
    });
    let result = operation(resource.client.as_mut().unwrap());
    if let Some(finished) = finished {
        let _ = finished.send(());
    }
    let timer_failed = timer.is_some_and(|timer| timer.join().is_err());
    let cancel_status = match operation_control.finish() {
        Ok(status) => status,
        Err(code) => {
            resource.client.take();
            return Err(NativeFailure::Code(code));
        }
    };
    let server_confirmed_cancel = result_is_query_cancelled(&result);
    if timer_failed {
        resource.client.take();
        return Err(NativeFailure::Code("POSTGRES_CANCEL_THREAD"));
    }
    if fired.load(Ordering::Acquire) {
        if !server_confirmed_cancel {
            resource.client.take();
        }
        return Err(NativeFailure::Code("TIMEOUT"));
    }
    if cancel_status == CancelStatus::Sent && !server_confirmed_cancel {
        resource.client.take();
        return Err(NativeFailure::Code("POSTGRES_CANCEL_RACE"));
    }
    result
}

fn result_is_query_cancelled<T>(result: &Result<T, NativeFailure>) -> bool {
    matches!(
        result,
        Err(NativeFailure::Database(error))
            if error
                .as_db_error()
                .is_some_and(|error| error.code().code() == "57014")
    )
}

fn execute_sql(
    resource: &mut ConnectionResource,
    sql: &str,
    parameters: &[Data],
    timeout: Option<u64>,
    request_id: Option<&str>,
) -> Data {
    if let Err(code) = validate_sql_and_parameters(sql, parameters) {
        return failure_response(code);
    }
    let transaction_active = resource.transaction_active;
    let next_transaction_state = transaction_state_after(sql, transaction_active);
    let result = run_operation(resource, timeout, request_id, |client| {
        let statement = client.prepare(sql)?;
        let values = bound_parameters(&statement, parameters).map_err(NativeFailure::Code)?;
        let references = parameter_references(&values);
        Ok(client.execute(&statement, &references)?)
    });
    match result {
        Ok(changed) => {
            resource.transaction_active = next_transaction_state;
            success_response(
                changed,
                native_metadata_from_state(next_transaction_state, Vec::new()),
            )
        }
        Err(error) => native_failure_response(error),
    }
}

fn query_sql(
    resource: &mut ConnectionResource,
    sql: &str,
    parameters: &[Data],
    timeout: Option<u64>,
    request_id: Option<&str>,
) -> Data {
    if let Err(code) = validate_sql_and_parameters(sql, parameters) {
        return failure_response(code);
    }
    let result = run_operation(resource, timeout, request_id, |client| {
        let statement = client.prepare(sql)?;
        let values = bound_parameters(&statement, parameters).map_err(NativeFailure::Code)?;
        let references = parameter_references(&values);
        query_rows(client, &statement, &references)
    });
    match result {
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
                Data::Map(native_metadata_from_state(
                    resource.transaction_active,
                    output.metadata,
                )),
            );
            Data::Map(response)
        }
        Err(error) => native_failure_response(error),
    }
}

fn query_rows(
    client: &mut Client,
    statement: &Statement,
    parameters: &[&(dyn ToSql + Sync)],
) -> Result<QueryOutput, NativeFailure> {
    if statement.columns().len() > MAX_COLUMNS {
        return Err(NativeFailure::Code("POSTGRES_COLUMN_LIMIT"));
    }
    let columns = statement
        .columns()
        .iter()
        .map(|column| column.name().to_owned())
        .collect::<Vec<_>>();
    if columns.iter().collect::<BTreeSet<_>>().len() != columns.len() {
        return Err(NativeFailure::Code("POSTGRES_COLUMN_DUPLICATE"));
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
            return Err(NativeFailure::Code("POSTGRES_ROW_LIMIT"));
        }
        let mut result = BTreeMap::new();
        for (index, name) in columns.iter().enumerate() {
            let value = decode_column(&row, index)
                .map_err(|_| NativeFailure::Code("POSTGRES_RESULT_TYPE"))?;
            bytes = bytes
                .saturating_add(name.len())
                .saturating_add(data_size(&value));
            if bytes > MAX_RESULT_BYTES {
                return Err(NativeFailure::Code("POSTGRES_RESULT_LIMIT"));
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

fn prepare_statement(
    resource: &mut ConnectionResource,
    parent_connection: u64,
    sql: &str,
    timeout: Option<u64>,
) -> Result<ResourceOutput, &'static str> {
    validate_sql_and_parameters(sql, &[])?;
    let statement = run_operation(resource, timeout, None, |client| Ok(client.prepare(sql)?))
        .map_err(native_failure_code)?;
    Ok(ResourceOutput::new(
        Box::new(StatementResource {
            magic: STATEMENT_MAGIC,
            statement,
            sql: sql.to_owned(),
            parent_connection,
        }),
        STATEMENT_TYPE,
        parent_connection,
        drop_statement,
    ))
}

fn execute_prepared(
    resource: &mut ConnectionResource,
    statement: &StatementResource,
    parameters: &[Data],
    timeout: Option<u64>,
    request_id: Option<&str>,
) -> Data {
    if parameters.len() > MAX_PARAMETERS {
        return failure_response("POSTGRES_PARAMETER_LIMIT");
    }
    let statement = statement.statement.clone();
    let transaction_active = resource.transaction_active;
    let result = run_operation(resource, timeout, request_id, |client| {
        let values = bound_parameters(&statement, parameters).map_err(NativeFailure::Code)?;
        let references = parameter_references(&values);
        let changed = client.execute(&statement, &references)?;
        Ok(changed)
    });
    match result {
        Ok(changed) => success_response(
            changed,
            native_metadata_from_state(transaction_active, Vec::new()),
        ),
        Err(error) => native_failure_response(error),
    }
}

fn query_prepared(
    resource: &mut ConnectionResource,
    statement: &StatementResource,
    parameters: &[Data],
    timeout: Option<u64>,
    request_id: Option<&str>,
) -> Data {
    if parameters.len() > MAX_PARAMETERS {
        return failure_response("POSTGRES_PARAMETER_LIMIT");
    }
    let statement = statement.statement.clone();
    let transaction_active = resource.transaction_active;
    let result = run_operation(resource, timeout, request_id, |client| {
        let values = bound_parameters(&statement, parameters).map_err(NativeFailure::Code)?;
        let references = parameter_references(&values);
        query_rows(client, &statement, &references)
    });
    match result {
        Ok(output) => query_response(output, transaction_active),
        Err(error) => native_failure_response(error),
    }
}

fn query_response(output: QueryOutput, transaction_active: bool) -> Data {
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
        Data::Map(native_metadata_from_state(
            transaction_active,
            output.metadata,
        )),
    );
    Data::Map(response)
}

fn statement_information(statement: &StatementResource) -> Data {
    let mut information = BTreeMap::new();
    information.insert("SQL".into(), Data::String(statement.sql.clone()));
    information.insert(
        "参数数".into(),
        Data::Integer(statement.statement.params().len() as i64),
    );
    information.insert(
        "参数类型".into(),
        Data::Array(
            statement
                .statement
                .params()
                .iter()
                .map(|ty| Data::String(ty.name().to_owned()))
                .collect(),
        ),
    );
    information.insert(
        "列".into(),
        Data::Array(
            statement
                .statement
                .columns()
                .iter()
                .enumerate()
                .map(|(index, column)| column_metadata(index, column.name(), column.type_()))
                .collect(),
        ),
    );
    information.insert(
        "资源类型".into(),
        Data::String(String::from_utf8_lossy(STATEMENT_TYPE).into_owned()),
    );
    Data::Map(information)
}

fn begin_transaction(resource: &mut ConnectionResource, options: &BTreeMap<String, Data>) -> Data {
    if resource.transaction_active {
        return failure_response("POSTGRES_TRANSACTION_ACTIVE");
    }
    let isolation = match optional_text(options, "隔离级别", "默认") {
        Ok("默认") => "",
        Ok("读未提交") => " ISOLATION LEVEL READ UNCOMMITTED",
        Ok("读已提交") => " ISOLATION LEVEL READ COMMITTED",
        Ok("可重复读") => " ISOLATION LEVEL REPEATABLE READ",
        Ok("可串行") => " ISOLATION LEVEL SERIALIZABLE",
        _ => return failure_response("POSTGRES_TRANSACTION_ISOLATION"),
    };
    let read_only = match optional_bool(options, "只读", false) {
        Ok(value) => value,
        Err(code) => return failure_response(code),
    };
    let deferrable = match optional_bool(options, "可延迟", false) {
        Ok(value) => value,
        Err(code) => return failure_response(code),
    };
    if deferrable && (!read_only || isolation != " ISOLATION LEVEL SERIALIZABLE") {
        return failure_response("POSTGRES_TRANSACTION_DEFERRABLE");
    }
    let access = if read_only {
        " READ ONLY"
    } else {
        " READ WRITE"
    };
    let deferral = if deferrable { " DEFERRABLE" } else { "" };
    let sql = format!("BEGIN{isolation}{access}{deferral}");
    let timeout = match timeout_argument(Some(&Data::Map(options.clone()))) {
        Ok(value) => value,
        Err(code) => return failure_response(code),
    };
    match execute_control(resource, &sql, timeout) {
        Ok(()) => {
            resource.transaction_active = true;
            success_response(0, native_metadata_from_state(true, Vec::new()))
        }
        Err(error) => native_failure_response(error),
    }
}

fn finish_transaction(resource: &mut ConnectionResource, operation: Operation) -> Data {
    if !resource.transaction_active {
        return failure_response("POSTGRES_TRANSACTION_STATE");
    }
    let sql = if matches!(operation, Operation::Commit) {
        "COMMIT"
    } else {
        "ROLLBACK"
    };
    let result = execute_control(resource, sql, None);
    resource.transaction_active = false;
    match result {
        Ok(()) => success_response(0, native_metadata_from_state(false, Vec::new())),
        Err(error) => native_failure_response(error),
    }
}

fn savepoint_control(resource: &mut ConnectionResource, operation: Operation, name: &str) -> Data {
    if !resource.transaction_active {
        return failure_response("POSTGRES_TRANSACTION_STATE");
    }
    let name = match quote_identifier(name, "POSTGRES_SAVEPOINT_NAME") {
        Ok(name) => name,
        Err(code) => return failure_response(code),
    };
    let sql = match operation {
        Operation::Savepoint => format!("SAVEPOINT {name}"),
        Operation::RollbackTo => format!("ROLLBACK TO SAVEPOINT {name}"),
        Operation::Release => format!("RELEASE SAVEPOINT {name}"),
        _ => unreachable!(),
    };
    match execute_control(resource, &sql, None) {
        Ok(()) => success_response(0, native_metadata_from_state(true, Vec::new())),
        Err(error) => native_failure_response(error),
    }
}

fn execute_control(
    resource: &mut ConnectionResource,
    sql: &str,
    timeout: Option<u64>,
) -> Result<(), NativeFailure> {
    run_operation(resource, timeout, None, |client| {
        Ok(client.batch_execute(sql)?)
    })
}

fn quote_identifier(name: &str, code: &'static str) -> Result<String, &'static str> {
    let name = name.trim();
    if name.is_empty() || name.len() > 255 || name.as_bytes().contains(&0) {
        return Err(code);
    }
    Ok(format!("\"{}\"", name.replace('"', "\"\"")))
}

fn cancellation_handle(
    resource: &ConnectionResource,
    parent_connection: u64,
) -> Result<ResourceOutput, &'static str> {
    let client = resource
        .client
        .as_ref()
        .ok_or("POSTGRES_CONNECTION_CLOSED")?;
    Ok(ResourceOutput::new(
        Box::new(CancellationResource {
            magic: CANCELLATION_MAGIC,
            token: client.cancel_token(),
            settings: resource.cancel_settings.clone(),
            operation_control: Arc::clone(&resource.operation_control),
        }),
        CANCELLATION_TYPE,
        parent_connection,
        drop_cancellation,
    ))
}

fn cancel_request(resource: &CancellationResource, request_id: &str) -> Data {
    match resource.operation_control.request_cancel(
        Some(request_id),
        &resource.token,
        &resource.settings,
    ) {
        Ok(sent) => {
            let mut metadata = BTreeMap::new();
            metadata.insert("已发送取消".into(), Data::Bool(sent));
            success_response(0, metadata)
        }
        Err(code) => failure_response(code),
    }
}

fn ping(resource: &mut ConnectionResource) -> Data {
    let transaction_active = resource.transaction_active;
    match run_operation(resource, Some(5_000), None, |client| {
        client.simple_query("SELECT 1")?;
        Ok(())
    }) {
        Ok(()) => success_response(
            0,
            native_metadata_from_state(transaction_active, Vec::new()),
        ),
        Err(error) => native_failure_response(error),
    }
}

fn schema_list(resource: &mut ConnectionResource) -> Data {
    catalog_operation(resource, |client| {
        let rows = client.query(
            "SELECT nspname \
             FROM pg_catalog.pg_namespace \
             WHERE nspname NOT LIKE 'pg\\_%' ESCAPE '\\' \
               AND nspname <> 'information_schema' \
             ORDER BY nspname",
            &[],
        )?;
        Ok(Data::Array(
            rows.into_iter()
                .map(|row| {
                    Data::Map(BTreeMap::from([(
                        "名称".into(),
                        Data::String(row.get::<_, String>(0)),
                    )]))
                })
                .collect(),
        ))
    })
}

fn table_list(resource: &mut ConnectionResource, schema: Option<&str>) -> Data {
    if schema.is_some_and(|value| !valid_catalog_name(value)) {
        return failure_response("POSTGRES_SCHEMA_NAME");
    }
    catalog_operation(resource, |client| {
        let rows = client.query(
            "SELECT n.nspname, c.relname, c.relkind::text, \
                    pg_catalog.obj_description(c.oid, 'pg_class') \
             FROM pg_catalog.pg_class AS c \
             JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace \
             WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') \
               AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\' \
               AND n.nspname <> 'information_schema' \
               AND ($1::text IS NULL OR n.nspname = $1) \
             ORDER BY n.nspname, c.relname",
            &[&schema],
        )?;
        Ok(Data::Array(
            rows.into_iter()
                .map(|row| {
                    let kind: String = row.get(2);
                    Data::Map(BTreeMap::from([
                        ("模式".into(), Data::String(row.get(0))),
                        ("名称".into(), Data::String(row.get(1))),
                        ("种类".into(), Data::String(relation_kind(&kind).into())),
                        (
                            "注释".into(),
                            row.get::<_, Option<String>>(3)
                                .map_or(Data::Nil, Data::String),
                        ),
                    ]))
                })
                .collect(),
        ))
    })
}

fn table_structure(resource: &mut ConnectionResource, schema: &str, table: &str) -> Data {
    if !valid_catalog_name(schema) || !valid_catalog_name(table) {
        return failure_response("POSTGRES_TABLE_NAME");
    }
    catalog_operation(resource, |client| {
        let overview = client.query_opt(
            "SELECT c.relkind::text, pg_catalog.obj_description(c.oid, 'pg_class') \
             FROM pg_catalog.pg_class AS c \
             JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace \
             WHERE n.nspname = $1 AND c.relname = $2 \
               AND c.relkind IN ('r', 'p', 'v', 'm', 'f')",
            &[&schema, &table],
        )?;
        let Some(overview) = overview else {
            return Ok(missing_table_structure(schema, table));
        };
        let kind: String = overview.get(0);
        let columns = column_information(client, schema, table)?;
        let primary_key = primary_key_information(client, schema, table)?;
        let constraints = constraint_information(client, schema, table)?;
        let indexes = index_information(client, schema, table)?;
        let foreign_keys = foreign_key_information(client, schema, table)?;
        Ok(Data::Map(BTreeMap::from([
            ("存在".into(), Data::Bool(true)),
            ("模式".into(), Data::String(schema.to_owned())),
            ("名称".into(), Data::String(table.to_owned())),
            ("种类".into(), Data::String(relation_kind(&kind).into())),
            (
                "注释".into(),
                overview
                    .get::<_, Option<String>>(1)
                    .map_or(Data::Nil, Data::String),
            ),
            ("列".into(), Data::Array(columns)),
            ("主键".into(), Data::Array(primary_key)),
            ("约束".into(), Data::Array(constraints)),
            ("索引".into(), Data::Array(indexes)),
            ("外键".into(), Data::Array(foreign_keys)),
        ])))
    })
}

fn catalog_operation<F>(resource: &mut ConnectionResource, operation: F) -> Data
where
    F: FnOnce(&mut Client) -> Result<Data, NativeFailure>,
{
    match run_operation(resource, Some(10_000), None, operation) {
        Ok(value) => value,
        Err(error) => native_failure_response(error),
    }
}

fn column_information(
    client: &mut Client,
    schema: &str,
    table: &str,
) -> Result<Vec<Data>, PgError> {
    let rows = client.query(
        "SELECT ordinal_position, column_name, data_type, udt_name, is_nullable, \
                column_default, is_identity, identity_generation, is_generated, \
                generation_expression, character_maximum_length, numeric_precision, \
                numeric_scale, datetime_precision \
         FROM information_schema.columns \
         WHERE table_schema = $1 AND table_name = $2 \
         ORDER BY ordinal_position",
        &[&schema, &table],
    )?;
    Ok(rows
        .into_iter()
        .map(|row| {
            Data::Map(BTreeMap::from([
                (
                    "序号".into(),
                    Data::Integer(i64::from(row.get::<_, i32>(0) - 1)),
                ),
                ("名称".into(), Data::String(row.get(1))),
                ("类型".into(), Data::String(row.get(2))),
                ("数据库类型".into(), Data::String(row.get(3))),
                ("可空".into(), Data::Bool(row.get::<_, String>(4) == "YES")),
                (
                    "默认值".into(),
                    optional_string_data(row.get::<_, Option<String>>(5)),
                ),
                ("自增".into(), Data::Bool(row.get::<_, String>(6) == "YES")),
                (
                    "自增策略".into(),
                    optional_string_data(row.get::<_, Option<String>>(7)),
                ),
                (
                    "生成".into(),
                    Data::Bool(row.get::<_, String>(8) != "NEVER"),
                ),
                (
                    "生成表达式".into(),
                    optional_string_data(row.get::<_, Option<String>>(9)),
                ),
                (
                    "最大长度".into(),
                    optional_i32_data(row.get::<_, Option<i32>>(10)),
                ),
                (
                    "数值精度".into(),
                    optional_i32_data(row.get::<_, Option<i32>>(11)),
                ),
                (
                    "数值刻度".into(),
                    optional_i32_data(row.get::<_, Option<i32>>(12)),
                ),
                (
                    "时间精度".into(),
                    optional_i32_data(row.get::<_, Option<i32>>(13)),
                ),
            ]))
        })
        .collect())
}

fn primary_key_information(
    client: &mut Client,
    schema: &str,
    table: &str,
) -> Result<Vec<Data>, PgError> {
    let rows = client.query(
        "SELECT a.attname \
         FROM pg_catalog.pg_index AS i \
         JOIN pg_catalog.pg_class AS c ON c.oid = i.indrelid \
         JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace \
         JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true \
         JOIN pg_catalog.pg_attribute AS a \
           ON a.attrelid = c.oid AND a.attnum = k.attnum \
         WHERE n.nspname = $1 AND c.relname = $2 AND i.indisprimary \
         ORDER BY k.ord",
        &[&schema, &table],
    )?;
    Ok(rows
        .into_iter()
        .map(|row| Data::String(row.get::<_, String>(0)))
        .collect())
}

fn constraint_information(
    client: &mut Client,
    schema: &str,
    table: &str,
) -> Result<Vec<Data>, PgError> {
    let rows = client.query(
        "SELECT con.conname, con.contype::text, \
                pg_catalog.pg_get_constraintdef(con.oid, true), con.convalidated \
         FROM pg_catalog.pg_constraint AS con \
         JOIN pg_catalog.pg_class AS c ON c.oid = con.conrelid \
         JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relname = $2 \
         ORDER BY con.conname",
        &[&schema, &table],
    )?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let kind: String = row.get(1);
            Data::Map(BTreeMap::from([
                ("名称".into(), Data::String(row.get(0))),
                ("种类".into(), Data::String(constraint_kind(&kind).into())),
                ("定义".into(), Data::String(row.get(2))),
                ("已验证".into(), Data::Bool(row.get(3))),
            ]))
        })
        .collect())
}

fn index_information(client: &mut Client, schema: &str, table: &str) -> Result<Vec<Data>, PgError> {
    let rows = client.query(
        "SELECT idx.relname, pg_catalog.pg_get_indexdef(i.indexrelid), \
                i.indisunique, i.indisprimary, i.indisvalid \
         FROM pg_catalog.pg_index AS i \
         JOIN pg_catalog.pg_class AS c ON c.oid = i.indrelid \
         JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace \
         JOIN pg_catalog.pg_class AS idx ON idx.oid = i.indexrelid \
         WHERE n.nspname = $1 AND c.relname = $2 \
         ORDER BY idx.relname",
        &[&schema, &table],
    )?;
    Ok(rows
        .into_iter()
        .map(|row| {
            Data::Map(BTreeMap::from([
                ("名称".into(), Data::String(row.get(0))),
                ("定义".into(), Data::String(row.get(1))),
                ("唯一".into(), Data::Bool(row.get(2))),
                ("主键".into(), Data::Bool(row.get(3))),
                ("有效".into(), Data::Bool(row.get(4))),
            ]))
        })
        .collect())
}

fn foreign_key_information(
    client: &mut Client,
    schema: &str,
    table: &str,
) -> Result<Vec<Data>, PgError> {
    let rows = client.query(
        "SELECT con.conname, rn.nspname, rc.relname, \
                pg_catalog.pg_get_constraintdef(con.oid, true), con.convalidated \
         FROM pg_catalog.pg_constraint AS con \
         JOIN pg_catalog.pg_class AS c ON c.oid = con.conrelid \
         JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace \
         JOIN pg_catalog.pg_class AS rc ON rc.oid = con.confrelid \
         JOIN pg_catalog.pg_namespace AS rn ON rn.oid = rc.relnamespace \
         WHERE n.nspname = $1 AND c.relname = $2 AND con.contype = 'f' \
         ORDER BY con.conname",
        &[&schema, &table],
    )?;
    Ok(rows
        .into_iter()
        .map(|row| {
            Data::Map(BTreeMap::from([
                ("名称".into(), Data::String(row.get(0))),
                ("目标模式".into(), Data::String(row.get(1))),
                ("目标表".into(), Data::String(row.get(2))),
                ("定义".into(), Data::String(row.get(3))),
                ("已验证".into(), Data::Bool(row.get(4))),
            ]))
        })
        .collect())
}

fn missing_table_structure(schema: &str, table: &str) -> Data {
    Data::Map(BTreeMap::from([
        ("存在".into(), Data::Bool(false)),
        ("模式".into(), Data::String(schema.to_owned())),
        ("名称".into(), Data::String(table.to_owned())),
        ("种类".into(), Data::Nil),
        ("注释".into(), Data::Nil),
        ("列".into(), Data::Array(Vec::new())),
        ("主键".into(), Data::Array(Vec::new())),
        ("约束".into(), Data::Array(Vec::new())),
        ("索引".into(), Data::Array(Vec::new())),
        ("外键".into(), Data::Array(Vec::new())),
    ]))
}

fn relation_kind(kind: &str) -> &'static str {
    match kind {
        "r" => "表",
        "p" => "分区表",
        "v" => "视图",
        "m" => "物化视图",
        "f" => "外部表",
        _ => "未知",
    }
}

fn constraint_kind(kind: &str) -> &'static str {
    match kind {
        "p" => "主键",
        "u" => "唯一",
        "f" => "外键",
        "c" => "检查",
        "x" => "排斥",
        "t" => "约束触发器",
        _ => "其他",
    }
}

fn optional_string_data(value: Option<String>) -> Data {
    value.map_or(Data::Nil, Data::String)
}

fn optional_i32_data(value: Option<i32>) -> Data {
    value.map_or(Data::Nil, |value| Data::Integer(i64::from(value)))
}

fn valid_catalog_name(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 512 && !value.as_bytes().contains(&0)
}

fn send_cancel(token: &CancelToken, settings: &CancelSettings) -> Result<(), &'static str> {
    match settings.mode {
        TlsMode::Disable => token.cancel_query(NoTls),
        TlsMode::Prefer | TlsMode::Require => {
            let tls = tls_connector(settings.root_pem.as_deref())?;
            token.cancel_query(tls)
        }
    }
    .map_err(|_| "POSTGRES_CANCEL_CONNECTION")
}

fn native_failure_code(error: NativeFailure) -> &'static str {
    match error {
        NativeFailure::Database(error) => error
            .as_db_error()
            .map(|error| sqlstate_code(error.code()))
            .unwrap_or("POSTGRES_CONNECTION"),
        NativeFailure::Code(code) => code,
    }
}

fn native_failure_response(error: NativeFailure) -> Data {
    match error {
        NativeFailure::Database(error) => postgres_failure(&error),
        NativeFailure::Code(code) => failure_response(code),
    }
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
    if (*ty == Type::JSON || *ty == Type::JSONB) && !matches!(value, Data::Nil) {
        return data_to_json(value)
            .map(|_| ())
            .map_err(|_| "POSTGRES_PARAMETER_TYPE");
    }
    match value {
        Data::Nil => Ok(()),
        Data::Bool(_) if *ty == Type::BOOL => Ok(()),
        Data::Integer(value) => validate_integer(*value, ty),
        Data::Number(value) => validate_number(*value, ty),
        Data::String(value) => validate_string(value, ty),
        Data::Bytes(_) if *ty == Type::BYTEA => Ok(()),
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
    if *ty == Type::JSON || *ty == Type::JSONB {
        return data_to_json(value)?.to_sql(ty, out);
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
        (Data::String(value), ty) if scalar_text_type(ty) => {
            out.extend_from_slice(value.as_bytes());
            Ok(IsNull::No)
        }
        (Data::Bytes(value), ty) if *ty == Type::BYTEA => value.to_sql(ty, out),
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
    let server_version = resource.server_version.clone();
    let tls_mode = resource.tls_mode.clone();
    let transaction_active = resource.transaction_active;
    let Some(client) = resource.client.as_mut() else {
        return failure_response("POSTGRES_CONNECTION_CLOSED");
    };
    let mut info = native_metadata_from_state(transaction_active, Vec::new());
    info.insert("PostgreSQL版本".into(), Data::String(server_version));
    info.insert("TLS模式".into(), Data::String(tls_mode));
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

fn native_metadata_from_state(
    transaction_active: bool,
    columns: Vec<Data>,
) -> BTreeMap<String, Data> {
    let mut metadata = BTreeMap::new();
    metadata.insert("后端".into(), Data::String("native-postgres".into()));
    metadata.insert("自动提交".into(), Data::Bool(!transaction_active));
    metadata.insert("事务中".into(), Data::Bool(transaction_active));
    metadata.insert("连接关闭".into(), Data::Bool(false));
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
        "25006" => "READ_ONLY",
        "25P02" => "TRANSACTION_ABORTED",
        "3D000" => "DATABASE_NOT_FOUND",
        "3F000" => "SCHEMA_NOT_FOUND",
        "42P01" => "TABLE_NOT_FOUND",
        "42703" => "COLUMN_NOT_FOUND",
        "42601" => "SYNTAX",
        "55P03" => "LOCK_NOT_AVAILABLE",
        "53300" => "CONNECTION_LIMIT",
        value if value.starts_with("08") => "CONNECTION",
        value if value.starts_with("28") => "AUTHENTICATION",
        value if value.starts_with("23") => "CONSTRAINT",
        value if value.starts_with("42") => "SQL",
        _ => "POSTGRES_ERROR",
    }
}

fn connect_error_code(error: PgError, tls_required: bool) -> &'static str {
    match error.as_db_error() {
        Some(error) => sqlstate_code(error.code()),
        None if tls_required => "POSTGRES_CONNECT_TLS",
        None => "POSTGRES_CONNECT",
    }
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

fn transaction_state_after(sql: &str, current: bool) -> bool {
    let normalized = sql
        .trim()
        .trim_end_matches(';')
        .split_whitespace()
        .map(str::to_ascii_uppercase)
        .collect::<Vec<_>>();
    match normalized.as_slice() {
        [first, ..] if first == "BEGIN" => true,
        [first, second, ..] if first == "START" && second == "TRANSACTION" => true,
        [first, ..] if first == "COMMIT" || first == "END" => false,
        [first, ..]
            if first == "ROLLBACK" && normalized.get(1).is_none_or(|value| value != "TO") =>
        {
            false
        }
        _ => current,
    }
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

fn require_range(arguments: &[Data], minimum: usize, maximum: usize) -> Result<(), &'static str> {
    (arguments.len() >= minimum && arguments.len() <= maximum)
        .then_some(())
        .ok_or("POSTGRES_ARGUMENT_COUNT")
}

fn timeout_argument(options: Option<&Data>) -> Result<Option<u64>, &'static str> {
    operation_options(options).map(|options| options.timeout)
}

fn operation_options(options: Option<&Data>) -> Result<OperationOptions, &'static str> {
    let Some(options) = options else {
        return Ok(OperationOptions::default());
    };
    if matches!(options, Data::Nil) {
        return Ok(OperationOptions::default());
    }
    let options = options.as_map().ok_or("POSTGRES_TIMEOUT_OPTION")?;
    let timeout = match options.get("超时毫秒") {
        None | Some(Data::Nil) => Ok(None),
        Some(Data::Integer(value)) if (0..=604_800_000).contains(value) => Ok(Some(*value as u64)),
        _ => Err("POSTGRES_TIMEOUT_OPTION"),
    }?;
    let request_id = options
        .get("请求标识")
        .filter(|value| !matches!(value, Data::Nil))
        .map(request_id)
        .transpose()?
        .map(str::to_owned);
    Ok(OperationOptions {
        timeout,
        request_id,
    })
}

fn request_id(value: &Data) -> Result<&str, &'static str> {
    let value = value.as_text().ok_or("POSTGRES_REQUEST_ID")?;
    if value.trim().is_empty() || value.len() > 256 || value.as_bytes().contains(&0) {
        return Err("POSTGRES_REQUEST_ID");
    }
    Ok(value)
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

fn optional_bool(
    values: &BTreeMap<String, Data>,
    key: &str,
    default: bool,
) -> Result<bool, &'static str> {
    match values.get(key) {
        None => Ok(default),
        Some(Data::Bool(value)) => Ok(*value),
        Some(_) => Err("POSTGRES_OPTION_TYPE"),
    }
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

unsafe fn connection_resource_with_handle<'a>(
    arguments: &[Data],
    host: HostApi,
) -> Result<(u64, &'a mut ConnectionResource), &'static str> {
    let Data::Resource(handle) = arguments.first().ok_or("POSTGRES_ARGUMENT_COUNT")? else {
        return Err("POSTGRES_ARGUMENT_TYPE");
    };
    let resource = unsafe { connection_by_handle(*handle, host) }?;
    Ok((*handle, resource))
}

unsafe fn connection_resource<'a>(
    arguments: &[Data],
    host: HostApi,
) -> Result<&'a mut ConnectionResource, &'static str> {
    let Data::Resource(handle) = arguments.first().ok_or("POSTGRES_ARGUMENT_COUNT")? else {
        return Err("POSTGRES_ARGUMENT_TYPE");
    };
    unsafe { connection_by_handle(*handle, host) }
}

unsafe fn connection_by_handle<'a>(
    handle: u64,
    host: HostApi,
) -> Result<&'a mut ConnectionResource, &'static str> {
    let getter = host.0.resource_get.ok_or("POSTGRES_HOST_RESOURCE")?;
    let mut raw = std::ptr::null_mut();
    if unsafe { getter(host.0.context, handle, &mut raw) } != abi::OK || raw.is_null() {
        return Err("POSTGRES_CONNECTION_CLOSED");
    }
    let resource = unsafe { &mut *raw.cast::<ConnectionResource>() };
    if resource.magic != CONNECTION_MAGIC {
        return Err("POSTGRES_RESOURCE_TYPE");
    }
    Ok(resource)
}

unsafe fn statement_resource<'a>(
    arguments: &[Data],
    host: HostApi,
) -> Result<&'a StatementResource, &'static str> {
    let Data::Resource(handle) = arguments.first().ok_or("POSTGRES_ARGUMENT_COUNT")? else {
        return Err("POSTGRES_ARGUMENT_TYPE");
    };
    let getter = host.0.resource_get.ok_or("POSTGRES_HOST_RESOURCE")?;
    let mut raw = std::ptr::null_mut();
    if unsafe { getter(host.0.context, *handle, &mut raw) } != abi::OK || raw.is_null() {
        return Err("POSTGRES_STATEMENT_CLOSED");
    }
    let resource = unsafe { &*raw.cast::<StatementResource>() };
    if resource.magic != STATEMENT_MAGIC {
        return Err("POSTGRES_RESOURCE_TYPE");
    }
    Ok(resource)
}

unsafe fn cancellation_resource<'a>(
    arguments: &[Data],
    host: HostApi,
) -> Result<&'a CancellationResource, &'static str> {
    let Data::Resource(handle) = arguments.first().ok_or("POSTGRES_ARGUMENT_COUNT")? else {
        return Err("POSTGRES_ARGUMENT_TYPE");
    };
    let getter = host.0.resource_get.ok_or("POSTGRES_HOST_RESOURCE")?;
    let mut raw = std::ptr::null_mut();
    if unsafe { getter(host.0.context, *handle, &mut raw) } != abi::OK || raw.is_null() {
        return Err("POSTGRES_CANCELLATION_CLOSED");
    }
    let resource = unsafe { &*raw.cast::<CancellationResource>() };
    if resource.magic != CANCELLATION_MAGIC {
        return Err("POSTGRES_RESOURCE_TYPE");
    }
    Ok(resource)
}

unsafe fn prepared_context<'a>(
    arguments: &[Data],
    host: HostApi,
) -> Result<(&'a StatementResource, &'a mut ConnectionResource), &'static str> {
    let statement = unsafe { statement_resource(arguments, host) }?;
    let connection = unsafe { connection_by_handle(statement.parent_connection, host) }?;
    if connection.client.is_none() {
        return Err("POSTGRES_CONNECTION_CLOSED");
    }
    Ok((statement, connection))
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

pub unsafe extern "C" fn drop_statement(resource: *mut c_void) {
    if !resource.is_null() {
        let mut resource = unsafe { Box::from_raw(resource.cast::<StatementResource>()) };
        resource.magic = 0;
        resource.sql.clear();
    }
}

pub unsafe extern "C" fn drop_cancellation(resource: *mut c_void) {
    if !resource.is_null() {
        let mut resource = unsafe { Box::from_raw(resource.cast::<CancellationResource>()) };
        resource.magic = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn response_map(value: &Data) -> &BTreeMap<String, Data> {
        value.as_map().expect("response must be a map")
    }

    fn assert_success(value: &Data) {
        assert_eq!(
            response_map(value).get("成功"),
            Some(&Data::Bool(true)),
            "unexpected native response: {value:?}"
        );
    }

    fn real_resource() -> Option<ConnectionResource> {
        let address = match std::env::var("YANXU_POSTGRES_TEST_URL") {
            Ok(address) => address,
            Err(_) if std::env::var_os("CI").is_some() => {
                panic!("CI must provide YANXU_POSTGRES_TEST_URL")
            }
            Err(_) => return None,
        };
        let mut values = BTreeMap::new();
        values.insert("地址".into(), Data::String(address));
        values.insert("TLS".into(), Data::String("禁用".into()));
        let settings = parse_open_settings(&values).unwrap();
        let mut client = connect(
            settings.config,
            settings.tls_mode,
            settings.root_pem.as_deref(),
        )
        .unwrap();
        let server_version = client
            .query_one("SHOW server_version", &[])
            .unwrap()
            .get::<_, String>(0);
        Some(ConnectionResource {
            magic: CONNECTION_MAGIC,
            client: Some(client),
            tls_mode: settings.tls_label,
            cancel_settings: CancelSettings {
                mode: settings.tls_mode,
                root_pem: settings.root_pem,
            },
            operation_control: Arc::new(OperationControl::new()),
            server_version,
            transaction_active: false,
        })
    }

    fn real_tls_configuration() -> Option<(String, String, String)> {
        let names = [
            "YANXU_POSTGRES_TLS_TEST_URL",
            "YANXU_POSTGRES_TLS_BAD_HOST_URL",
            "YANXU_POSTGRES_TLS_ROOT_PEM",
        ];
        let values = names.map(std::env::var);
        if values.iter().all(Result::is_err) && std::env::var_os("CI").is_none() {
            return None;
        }
        Some((
            values[0]
                .as_ref()
                .unwrap_or_else(|_| panic!("{} is required", names[0]))
                .clone(),
            values[1]
                .as_ref()
                .unwrap_or_else(|_| panic!("{} is required", names[1]))
                .clone(),
            values[2]
                .as_ref()
                .unwrap_or_else(|_| panic!("{} is required", names[2]))
                .clone(),
        ))
    }

    fn tls_settings(address: String, root_pem: String) -> OpenSettings {
        let mut values = BTreeMap::new();
        values.insert("地址".into(), Data::String(address));
        values.insert("TLS".into(), Data::String("验证完整".into()));
        values.insert(
            "选项".into(),
            Data::Map(BTreeMap::from([(
                "根证书PEM".into(),
                Data::String(root_pem),
            )])),
        );
        parse_open_settings(&values).unwrap()
    }

    #[test]
    fn rejects_missing_identity_fields() {
        let values = BTreeMap::new();
        assert_eq!(
            parse_open_settings(&values).err(),
            Some("POSTGRES_OPEN_CONFIG")
        );
    }

    #[test]
    fn coalesces_concurrent_cancellation_requests() {
        let control = Arc::new(OperationControl::new());
        let send_count = Arc::new(AtomicUsize::new(0));
        let idle_count = Arc::clone(&send_count);
        assert_eq!(
            control.request_cancel_with(Some("idle"), || {
                idle_count.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }),
            Ok(false)
        );
        control.begin(Some("request-1")).unwrap();
        let mismatch_count = Arc::clone(&send_count);
        assert_eq!(
            control.request_cancel_with(Some("request-2"), || {
                mismatch_count.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }),
            Err("POSTGRES_CANCEL_REQUEST")
        );

        let (started_sender, started_receiver) = mpsc::channel();
        let (release_sender, release_receiver) = mpsc::channel();
        let first_control = Arc::clone(&control);
        let first_count = Arc::clone(&send_count);
        let first = thread::spawn(move || {
            first_control.request_cancel_with(Some("request-1"), || {
                first_count.fetch_add(1, Ordering::Relaxed);
                started_sender.send(()).unwrap();
                release_receiver.recv().unwrap();
                Ok(())
            })
        });
        started_receiver.recv().unwrap();
        let second_control = Arc::clone(&control);
        let second_count = Arc::clone(&send_count);
        let second = thread::spawn(move || {
            second_control.request_cancel_with(Some("request-1"), || {
                second_count.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
        });
        release_sender.send(()).unwrap();
        assert_eq!(first.join().unwrap(), Ok(true));
        assert_eq!(second.join().unwrap(), Ok(true));
        assert_eq!(send_count.load(Ordering::Relaxed), 1);
        assert_eq!(control.finish(), Ok(CancelStatus::Sent));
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
    fn rejects_invalid_tls_root() {
        assert!(matches!(
            tls_connector(Some("not a PEM certificate")),
            Err("POSTGRES_TLS_ROOT")
        ));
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
            validate_parameter(&Data::Bytes(vec![0, 1]), &Type::JSONB),
            Err("POSTGRES_PARAMETER_TYPE")
        );
        assert_eq!(
            validate_parameter(&Data::String("not-a-uuid".into()), &Type::UUID),
            Err("POSTGRES_PARAMETER_TYPE")
        );
        assert!(validate_parameter(&Data::String("文字值".into()), &Type::JSONB).is_ok());
        assert!(validate_parameter(&Data::Integer(10), &Type::JSONB).is_ok());
        assert!(validate_parameter(&Data::Bool(true), &Type::JSONB).is_ok());
    }

    #[test]
    fn tracks_only_top_level_transaction_controls() {
        assert!(transaction_state_after(
            "BEGIN ISOLATION LEVEL SERIALIZABLE",
            false
        ));
        assert!(transaction_state_after(
            "ROLLBACK TO SAVEPOINT nested",
            true
        ));
        assert!(!transaction_state_after("COMMIT", true));
        assert!(!transaction_state_after("ROLLBACK;", true));
        assert!(transaction_state_after("UPDATE items SET value = 1", true));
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
        assert_eq!(
            sqlstate_code(&SqlState::READ_ONLY_SQL_TRANSACTION),
            "READ_ONLY"
        );
        assert_eq!(sqlstate_code(&SqlState::UNDEFINED_TABLE), "TABLE_NOT_FOUND");
        assert_eq!(
            sqlstate_code(&SqlState::IN_FAILED_SQL_TRANSACTION),
            "TRANSACTION_ABORTED"
        );
    }

    #[test]
    fn preserves_large_integers_as_text() {
        assert_eq!(safe_integer(i64::MAX), Data::String(i64::MAX.to_string()));
        assert_eq!(safe_integer(42), Data::Integer(42));
    }

    #[test]
    fn real_postgres_lifecycle_when_configured() {
        let Some(mut resource) = real_resource() else {
            return;
        };
        let table = format!("yanxu_native_{}", std::process::id());
        let enum_name = format!("yanxu_state_{}", std::process::id());
        let quoted = quote_identifier(&table, "TEST").unwrap();
        let quoted_enum = quote_identifier(&enum_name, "TEST").unwrap();
        resource
            .client
            .as_mut()
            .unwrap()
            .batch_execute(&format!(
                "DROP TABLE IF EXISTS {quoted} CASCADE; DROP TYPE IF EXISTS {quoted_enum} CASCADE"
            ))
            .unwrap();
        assert_success(&execute_sql(
            &mut resource,
            &format!("CREATE TYPE {quoted_enum} AS ENUM ('normal', 'paused')"),
            &[],
            None,
            None,
        ));
        let create = format!(
            "CREATE TABLE {quoted}(\
             id BIGSERIAL PRIMARY KEY,\
             name TEXT NOT NULL UNIQUE,\
             profile JSONB NOT NULL DEFAULT '{{}}',\
             tags INT4[] NOT NULL DEFAULT '{{}}',\
             uid UUID,\
             amount NUMERIC,\
             moment TIMESTAMPTZ,\
             state {quoted_enum} NOT NULL DEFAULT 'normal',\
             state_history {quoted_enum}[] NOT NULL DEFAULT '{{}}',\
             parent_id BIGINT REFERENCES {quoted}(id))"
        );
        assert_success(&execute_sql(&mut resource, &create, &[], None, None));

        let mut profile = BTreeMap::new();
        profile.insert("等级".into(), Data::Integer(10));
        profile.insert("启用".into(), Data::Bool(true));
        let insert = format!(
            "INSERT INTO {quoted}(name, profile, tags, uid, amount, moment, state, state_history) \
             VALUES($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id"
        );
        let inserted = query_sql(
            &mut resource,
            &insert,
            &[
                Data::String("子衿".into()),
                Data::Map(profile.clone()),
                Data::Array(vec![Data::Integer(1), Data::Nil, Data::Integer(3)]),
                Data::String("018f0d56-7b15-7c2a-9b31-4ed69f951234".into()),
                Data::String("123.4500".into()),
                Data::String("2026-07-17T01:02:03+00:00".into()),
                Data::String("normal".into()),
                Data::Array(vec![
                    Data::String("normal".into()),
                    Data::String("paused".into()),
                ]),
            ],
            None,
            None,
        );
        assert_success(&inserted);

        let select = format!(
            "SELECT name, profile, tags, uid, amount, moment, state, state_history \
             FROM {quoted} WHERE name = $1"
        );
        let statement = resource.client.as_mut().unwrap().prepare(&select).unwrap();
        let prepared = StatementResource {
            magic: STATEMENT_MAGIC,
            statement,
            sql: select,
            parent_connection: 0,
        };
        let selected = query_prepared(
            &mut resource,
            &prepared,
            &[Data::String("子衿".into())],
            None,
            None,
        );
        assert_success(&selected);
        let rows = response_map(&selected)
            .get("行")
            .unwrap()
            .as_array()
            .unwrap();
        let row = rows[0].as_map().unwrap();
        assert_eq!(row.get("profile"), Some(&Data::Map(profile)));
        assert_eq!(
            row.get("tags"),
            Some(&Data::Array(vec![
                Data::Integer(1),
                Data::Nil,
                Data::Integer(3),
            ]))
        );
        assert_eq!(row.get("amount"), Some(&Data::String("123.4500".into())));
        assert_eq!(row.get("state"), Some(&Data::String("normal".into())));
        assert_eq!(
            row.get("state_history"),
            Some(&Data::Array(vec![
                Data::String("normal".into()),
                Data::String("paused".into()),
            ]))
        );

        let schemas = schema_list(&mut resource).as_array().unwrap().to_vec();
        assert!(schemas.iter().any(|schema| {
            schema.as_map().and_then(|schema| schema.get("名称"))
                == Some(&Data::String("public".into()))
        }));
        let tables = table_list(&mut resource, Some("public"))
            .as_array()
            .unwrap()
            .to_vec();
        assert!(tables.iter().any(|item| {
            item.as_map().and_then(|item| item.get("名称")) == Some(&Data::String(table.clone()))
        }));
        let structure = table_structure(&mut resource, "public", &table);
        let structure = structure.as_map().unwrap();
        assert_eq!(structure.get("存在"), Some(&Data::Bool(true)));
        assert_eq!(
            structure.get("主键").unwrap().as_array().unwrap(),
            &[Data::String("id".into())]
        );
        assert_eq!(structure.get("列").unwrap().as_array().unwrap().len(), 10);
        assert!(structure.get("索引").unwrap().as_array().unwrap().len() >= 2);
        assert_eq!(structure.get("外键").unwrap().as_array().unwrap().len(), 1);
        let hostile = table_structure(&mut resource, "public", "missing' OR true --");
        assert_eq!(
            hostile.as_map().unwrap().get("存在"),
            Some(&Data::Bool(false))
        );
        assert_eq!(
            table_structure(&mut resource, "public", &table)
                .as_map()
                .unwrap()
                .get("存在"),
            Some(&Data::Bool(true))
        );

        let duplicate = format!("INSERT INTO {quoted}(name) VALUES($1)");
        let failed = execute_sql(
            &mut resource,
            &duplicate,
            &[Data::String("子衿".into())],
            None,
            None,
        );
        assert_eq!(
            response_map(&failed).get("代码"),
            Some(&Data::String("UNIQUE".into()))
        );

        assert_success(&begin_transaction(
            &mut resource,
            &BTreeMap::from([("隔离级别".into(), Data::String("读已提交".into()))]),
        ));
        let transaction_insert = format!("INSERT INTO {quoted}(name) VALUES($1)");
        assert_success(&execute_sql(
            &mut resource,
            &transaction_insert,
            &[Data::String("事务甲".into())],
            None,
            None,
        ));
        assert_success(&savepoint_control(
            &mut resource,
            Operation::Savepoint,
            "嵌套点",
        ));
        assert_success(&execute_sql(
            &mut resource,
            &transaction_insert,
            &[Data::String("事务乙".into())],
            None,
            None,
        ));
        assert_success(&savepoint_control(
            &mut resource,
            Operation::RollbackTo,
            "嵌套点",
        ));
        assert_success(&savepoint_control(
            &mut resource,
            Operation::Release,
            "嵌套点",
        ));
        let transaction_count = query_sql(
            &mut resource,
            &format!("SELECT count(*) AS count FROM {quoted} WHERE name IN ($1, $2)"),
            &[Data::String("事务甲".into()), Data::String("事务乙".into())],
            None,
            None,
        );
        let transaction_rows = response_map(&transaction_count)
            .get("行")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(
            transaction_rows[0].as_map().unwrap().get("count"),
            Some(&Data::Integer(1))
        );
        assert_success(&finish_transaction(&mut resource, Operation::Rollback));
        let rolled_back = query_sql(
            &mut resource,
            &format!("SELECT count(*) AS count FROM {quoted} WHERE name IN ($1, $2)"),
            &[Data::String("事务甲".into()), Data::String("事务乙".into())],
            None,
            None,
        );
        let rolled_back_rows = response_map(&rolled_back)
            .get("行")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(
            rolled_back_rows[0].as_map().unwrap().get("count"),
            Some(&Data::Integer(0))
        );

        let timed_out = query_sql(
            &mut resource,
            "SELECT pg_sleep(0.2) AS slept",
            &[],
            Some(20),
            Some("timeout-request"),
        );
        assert_eq!(
            response_map(&timed_out).get("代码"),
            Some(&Data::String("TIMEOUT".into()))
        );
        assert_success(&ping(&mut resource));

        let cancellation = CancellationResource {
            magic: CANCELLATION_MAGIC,
            token: resource.client.as_ref().unwrap().cancel_token(),
            settings: resource.cancel_settings.clone(),
            operation_control: Arc::clone(&resource.operation_control),
        };
        let idle_cancel = cancel_request(&cancellation, "idle-request");
        assert_success(&idle_cancel);
        assert_eq!(
            response_map(&idle_cancel)
                .get("元数据")
                .unwrap()
                .as_map()
                .unwrap()
                .get("已发送取消"),
            Some(&Data::Bool(false))
        );
        assert_success(&ping(&mut resource));

        let operation_control = Arc::clone(&resource.operation_control);
        let explicitly_cancelled = thread::scope(|scope| {
            let query = scope.spawn(|| {
                query_sql(
                    &mut resource,
                    "SELECT pg_sleep(5) AS slept",
                    &[],
                    None,
                    Some("explicit-request"),
                )
            });
            for _ in 0..1_000 {
                if operation_control.active_request_is("explicit-request") {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
            assert!(operation_control.active_request_is("explicit-request"));
            thread::sleep(Duration::from_millis(25));
            let mismatched = cancel_request(&cancellation, "other-request");
            assert_eq!(
                response_map(&mismatched).get("代码"),
                Some(&Data::String("POSTGRES_CANCEL_REQUEST".into()))
            );
            assert_success(&cancel_request(&cancellation, "explicit-request"));
            query.join().unwrap()
        });
        assert_eq!(
            response_map(&explicitly_cancelled).get("代码"),
            Some(&Data::String("CANCELLED".into()))
        );
        assert_success(&ping(&mut resource));

        assert_success(&execute_sql(
            &mut resource,
            &format!("DROP TABLE {quoted}"),
            &[],
            None,
            None,
        ));
        assert_eq!(
            table_structure(&mut resource, "public", &table)
                .as_map()
                .unwrap()
                .get("存在"),
            Some(&Data::Bool(false))
        );
        assert_success(&execute_sql(
            &mut resource,
            &format!("DROP TYPE {quoted_enum}"),
            &[],
            None,
            None,
        ));
    }

    #[test]
    fn real_postgres_tls_when_configured() {
        let Some((address, bad_host_address, root_pem)) = real_tls_configuration() else {
            return;
        };
        let settings = tls_settings(address, root_pem.clone());
        assert_eq!(settings.tls_mode, TlsMode::Require);
        let mut client = connect(
            settings.config,
            settings.tls_mode,
            settings.root_pem.as_deref(),
        )
        .unwrap();
        let encrypted = client
            .query_one(
                "SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_backend_pid()",
                &[],
            )
            .unwrap()
            .get::<_, bool>(0);
        assert!(encrypted);
        drop(client);

        let bad_settings = tls_settings(bad_host_address, root_pem);
        assert_eq!(
            connect(
                bad_settings.config,
                bad_settings.tls_mode,
                bad_settings.root_pem.as_deref(),
            )
            .err(),
            Some("POSTGRES_CONNECT_TLS")
        );
    }
}
