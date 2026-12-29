const looks = {
  primary: "border-primary bg-primary text-primary-foreground hover:bg-primary/85",
  plain: "border-border bg-card hover:border-faint",
};

export function Button({ look = "plain", className = "", ...props }: React.ComponentProps<"button"> & { look?: keyof typeof looks }) {
  return (
    <button
      type="button"
      className={`inline-flex min-h-11 items-center justify-center rounded-xl border px-4 text-[14.5px] font-semibold whitespace-nowrap disabled:opacity-45 ${looks[look]} ${className}`}
      {...props}
    />
  );
}
