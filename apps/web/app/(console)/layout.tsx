import { ConsoleShell } from "@authreins/console/components/console-shell";

export default async function ConsoleLayout({ children }: { children: React.ReactNode }) {
  return <ConsoleShell>{children}</ConsoleShell>;
}
