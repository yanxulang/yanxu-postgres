# 参与贡献

## 开发环境

需要言序 1.1.12 或更新兼容版本、Rust 1.86 或更新版本，以及一个受控的 PostgreSQL 14 至 18 测试实例。TLS 集成测试还需要仅用于测试的 CA、服务端证书和私钥；私钥不得写入仓库。

所有测试连接地址、密码和临时证书路径都应通过命令参数或进程环境传入，不应写入源码、清单、锁文件或测试快照。

## 改动边界

- 公共 API 保持中文、显式、可组合，并复用 `言库` 的协议对象；
- SQL 模板和值参数始终分离，动态标识符必须明确引用；
- 新增 PostgreSQL 类型映射时同时覆盖空值、数组、越界和错误路径；
- 原生 ABI 变更须保持固定 C 布局并验证宿主资源生命周期；
- 新增迁移行为须覆盖并发锁、失败回滚、校验和漂移和旧登记；
- 文档只描述已实现且经过测试的行为。

## 本地检查

从多仓工作区根目录执行，以下 `<仓库>` 代表 `yanxu-libraries-workspace/repos/yanxu-postgres`：

```sh
cargo fmt --manifest-path <仓库>/Cargo.toml --all -- --check
cargo clippy --manifest-path <仓库>/Cargo.toml --workspace --all-targets --locked -- -D warnings
cargo test --manifest-path <仓库>/Cargo.toml --workspace --locked
yanxu 查 <仓库>/src/言库象城.yx
yanxu 字节 <仓库>/tests/基线.yx
yanxu 字节 <仓库>/tests/路径与能力.yx
yanxu 字节 <仓库>/tests/迁移计划.yx
```

真实 PostgreSQL、TLS、消费者、示例和 YXB 验证需使用本地临时服务。不要把命令行中的连接地址复制到提交内容。

文档门禁先生成 API 清单，再校验公开名称与链接：

```sh
yanxu 文 --json <仓库>/src/言库象城.yx /tmp/yanxu-postgres-api.json
ruby <仓库>/scripts/verify_docs.rb /tmp/yanxu-postgres-api.json <仓库>
```

## 提交与评审

每个提交应只包含一个可独立验证的功能、修复、测试、文档或发布步骤。提交前检查格式、测试、锁文件和差异；不要提交数据库凭据、证书私钥、构建缓存或临时数据库数据。

涉及公共 API、错误代码、类型映射、TLS、迁移登记或制品格式的改动，请在 PR 中说明兼容影响、迁移方式和实际验证命令。
