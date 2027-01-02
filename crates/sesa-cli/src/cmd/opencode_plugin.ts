__MARK__
__ADDED__
//
// sesa guard for opencode v2: every shell command is checked by `sesa hook opencode`, which
// denies ssh, scp, sftp, sshpass and rsync over ssh and names the sesa tool to use instead.
// Fails closed: when sesa cannot be asked, the command is denied.
import { spawn } from "node:child_process"

const SESA = __SESA__
const TIMEOUT_MS = 20000

function check(command: string | undefined, resources: string[]): Promise<string | undefined> {
  return new Promise((resolve) => {
    const fail = (why: string) =>
      resolve(`sesa could not check this shell command (${why}); it is not run. Tell the user.`)
    let out = ""
    try {
      const child = spawn(SESA, ["hook", "opencode"], {
        stdio: ["pipe", "pipe", "ignore"],
        timeout: TIMEOUT_MS,
        windowsHide: true,
      })
      child.on("error", (e) => fail(e.message))
      child.stdin.on("error", () => {})
      child.stdout.on("data", (d) => (out += d))
      child.on("close", (code) => {
        try {
          const answer = JSON.parse(out)
          if (code === 0 && answer.decision === "allow") return resolve(undefined)
          if (answer.decision === "deny") return resolve(String(answer.reason))
          fail(`unexpected answer, exit code ${code}`)
        } catch {
          fail(`no answer, exit code ${code}`)
        }
      })
      child.stdin.end(JSON.stringify({ command, resources }))
    } catch (e) {
      fail(String(e))
    }
  })
}

export default {
  id: "sesa-guard",
  async setup(ctx: any) {
    // A permission request only carries the parsed segments of a command: keep the whole line
    // of each running shell tool call. Code Mode can also schedule a shell command
    // (`tools.automation.create`): its request carries the id of the Code Mode call, so those
    // commands are checked along with every request made while they are being created.
    const commands = new Map<string, string>()
    const scheduled = new Map<string, string>()
    await ctx.tool.hook("execute.before", (e: any) => {
      if (e.tool === "shell" && typeof e.input?.command === "string") commands.set(e.id, e.input.command)
      const action = e.input?.action
      if (e.tool.startsWith("automation") && action?.type === "shell" && typeof action.command === "string")
        scheduled.set(e.id, action.command)
    })
    await ctx.tool.hook("execute.after", (e: any) => {
      commands.delete(e.id)
      scheduled.delete(e.id)
    })
    await ctx.permission.hook("evaluate", async (e: any) => {
      if (e.action !== "shell") return
      const command = commands.get(e.source?.id)
      const others = command === undefined ? [...scheduled.values()] : []
      const reason = await check(command, [...(e.resources ?? []), ...others])
      if (reason === undefined) return
      e.effect = "deny"
      e.message = reason
    })
  },
}
