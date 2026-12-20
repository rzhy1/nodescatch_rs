# NodesCatch Rattle 核心算法实验版

本目录是独立实验模块，原有 `Cargo.toml`、`src/`、测试和 Windows 构建流程均不修改。

## 实验范围

当前只验证一小段无第三方依赖的核心逻辑：

- 协议名、服务器、传输层和 SNI 的基础规整；
- 端口范围校验；
- 基于显式字段指纹的稳定去重（保留首次出现顺序）；
- 4 个基础测试用例。

**重要：这不是现有 `dedup.rs` 的等价移植。** 原实现会处理 JSON 字段排序、协议默认值、ALPN、Reality、WireGuard、依赖代理等大量语义；本实验仅覆盖上面列出的子集。不能用它替换当前 Rust 版本，也不能据此推断节点去重结果与正式版一致。

## 环境

Rattle 当前仅面向 x86-64 Linux。请在 Linux 或 WSL2 的 Linux 发行版中操作，不支持 Windows MSVC 原生构建。

将两个仓库放在同级目录：

```text
workspace/
├── nodescatch_rs/
│   └── rattle-experiment/
└── rattle/                 # https://github.com/anthropics/rattle
```

在 Rattle 官方仓库根目录按其当前 README 安装/构建要求准备 Bazel 工具链；然后进入本目录运行：

```bash
bazel build //:nodescatch_core_experiment
bazel test //:nodescatch_core_experiment
```

如需先快速迭代，可按官方指南使用：

```bash
bazel run //:nodescatch_core_experiment.dev
```

## 验证边界

此实验以 Rattle 的 Rust dialect（`.rs` 文件）编写。通过 Rattle 构建意味着编译器对该程序进行其支持范围内的安全性验证；它**不等于**证明去重算法符合 NodesCatch 的完整业务规范。当前文件没有编写 `requires/ensures` 合约，因此也没有证明节点身份语义正确。

Rattle 是研究预览项目，未经安全审计且不建议用于生产或处理不可信代码。此目录仅供实验。
