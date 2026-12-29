import Link from "next/link";

const looks = {
  primary: "border-transparent bg-primary text-primary-foreground shadow-button hover:bg-primary-strong",
  plain: "border-border bg-card shadow-xs hover:border-faint/50 hover:bg-canvas/60",
  danger: "border-border bg-card text-destructive shadow-xs hover:border-destructive/40 hover:bg-destructive-soft",
};
const shape = "inline-flex min-h-10.5 items-center justify-center gap-2 rounded-xl border px-4 text-[14.5px] font-medium whitespace-nowrap transition-colors disabled:pointer-events-none disabled:opacity-45 pointer-coarse:min-h-11";

type Look = { look?: keyof typeof looks };

export function Button({ look = "plain", className = "", ...props }: React.ComponentProps<"button"> & Look) {
  return <button type="button" className={`${shape} ${looks[look]} ${className}`} {...props} />;
}

export function LinkButton({ look = "plain", className = "", ...props }: React.ComponentProps<typeof Link> & Look) {
  return <Link className={`${shape} ${looks[look]} ${className}`} {...props} />;
}
