import { spawn } from "node:child_process"
import { Plugin } from "@opencode/plugin"

type ToolEvent = { tool: string; input: Record<string, unknown> }

const toolNames: Record<string, string> = {
  write: "Write", edit: "Edit", multiedit: "MultiEdit",
  bash: "Bash", patch: "apply_patch"
}

async function enforce(cwd: string, event: ToolEvent): Promise<void> {
  const child = spawn("rust-force", ["hook", "opencode"], {
    cwd, stdio: ["pipe", "ignore", "pipe"]
  })
  let stderr = ""
  child.stderr.setEncoding("utf8").on("data", (chunk: string) => { stderr += chunk })
  child.stdin.end(JSON.stringify({
    hook_event_name: "PreToolUse",
    tool_name: toolNames[event.tool.toLowerCase()] ?? event.tool,
    tool_input: event.input,
    cwd
  }))
  const code = await new Promise<number>((resolve, reject) => {
    child.once("error", reject)
    child.once("close", value => resolve(value ?? 1))
  })
  if (code !== 0) throw new Error(stderr.trim() || ("rust-force denied " + event.tool))
}

export default Plugin.define({
  id: "rust-force",
  async setup(ctx) {
    await ctx.tool.hook("execute.before", event =>
      enforce(ctx.location.directory, { tool: event.tool, input: event.input as Record<string, unknown> }))
  }
})
