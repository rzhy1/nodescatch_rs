//! 核心模块（供基准测试与集成测试复用）。
//! 二进制入口在 `src/main.rs`，两者共享同一套模块实现。

pub mod converter;
pub mod dedup;
pub mod model;
pub mod parser;
pub mod probe;
pub mod session;
