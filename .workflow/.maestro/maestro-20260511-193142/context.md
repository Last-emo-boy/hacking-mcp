# Maestro Plan: tool_adapters 解耦迭代

## 目标

先从最高收益的边界开始，把 `src/hacking_mcp/mcp_tools/tool_adapters.py` 中的 adapter spec 构建职责拆到独立模块，同时保持现有 `hacking_mcp.mcp_tools.tool_adapters` 公共导入兼容。

## 任务

1. 新增 `adapter_specs.py`，承载 `MCP_TOOL_PREFIX`、`LOCAL_TARGET_CATEGORIES`、`ToolAdapterSpec`、`build_adapter_specs` 和相关 spec helper。
2. 更新 `tool_adapters.py` 为 runtime/compat facade，继续导出原有公共 API。
3. 更新 `adapters/generic.py` 的内部导入，避免继续依赖 `tool_adapters.py` 的私有 spec 构建实现。
4. 运行 `tests/tool_adapters/test_core.py`、`tests/tool_adapters/test_registration.py`、`tests/tool_adapters` 和全量 `tests/`。

## 验收

- 现有从 `hacking_mcp.mcp_tools.tool_adapters` 导入的调用方不需要改。
- `build_adapter_specs()` 行为保持一致。
- 未安装 / policy-blocked 工具不注册 dedicated toolcall 的语义保持不变。
- 测试全绿后提交。

## 执行结果

- 新增 `src/hacking_mcp/mcp_tools/adapter_specs.py`，承载 adapter spec 构建逻辑。
- `src/hacking_mcp/mcp_tools/tool_adapters.py` 保留 runtime 注册和兼容导出。
- `src/hacking_mcp/mcp_tools/adapters/generic.py` 改为从 `adapter_specs.py` 导入 `ToolAdapterSpec`。

## 验证

- `python -m pytest tests/tool_adapters -q`：248 passed。
- `python -m pytest tests/ -q`：464 passed。
- 兼容导入检查：`ToolAdapterSpec` 仍可从 `hacking_mcp.mcp_tools.tool_adapters` 导入，且与 `adapter_specs.ToolAdapterSpec` 是同一对象。
