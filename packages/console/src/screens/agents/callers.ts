import type { CallerMode } from "../../lib/types";

export const callers: Record<CallerMode, { label: string; hint: string }> = {
  single_owner: { label: "One person", hint: "A coding agent such as Claude Code" },
  shared_bot: { label: "A shared bot", hint: "It acts for several people, and rules can depend on who asks" },
  autonomous: { label: "Nobody, it runs by itself", hint: "A workflow or a schedule" },
};
