import Link from "next/link";

const looks = {
  primary: "border-primary bg-primary text-primary-foreground hover:bg-primary/85",
  plain: "border-border bg-card hover:border-faint",
  danger: "border-border bg-card text-destructive hover:border-destructive",
};
const shape = "inline-flex min-h-11 items-center justify-center rounded-xl border px-4 text-[14.5px] font-semibold whitespace-nowrap disabled:opacity-45";

type Look = { look?: keyof typeof looks };

export function Button({ look = "plain", className = "", ...props }: React.ComponentProps<"button"> & Look) {
  return <button type="button" className={`${shape} ${looks[look]} ${className}`} {...props} />;
}

export function LinkButton({ look = "plain", className = "", ...props }: React.ComponentProps<typeof Link> & Look) {
  return <Link className={`${shape} ${looks[look]} ${className}`} {...props} />;
}
