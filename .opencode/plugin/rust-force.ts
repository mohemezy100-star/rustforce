import type { Plugin } from "@opencode-ai/plugin";

// OpenCode tool names → rust-force canonical names.
const TOOL_MAP: Record<string, string> = {
  write: "Write",
  edit: "Edit",
  bash: "Bash",
  patch: "apply_patch",
  multiedit: "MultiEdit",
};

export const RustForcePlugin: Plugin = async ({ $, directory }) => ({
  "tool.execute.before": async (input, output) => {
    const toolName = TOOL_MAP[input.tool.toLowerCase()] ?? input.tool;
    const payload = {
      hook_event_name: "PreToolUse",
      tool_name: toolName,
      tool_input: output.args ?? {},
      cwd: directory,
    };

    const res = await $`echo ${JSON.stringify(payload)} | rust-force hook opencode`
      .nothrow()
      .quiet();

    if (res.exitCode === 2) {
      throw new Error(
        res.stderr.toString().trim() || "blocked by rust-force"
      );
    }
  },
});
