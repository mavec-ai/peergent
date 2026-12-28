import { Link } from "react-router-dom";

export function NotFoundPage() {
  return (
    <div className="flex min-h-[50vh] flex-col items-center justify-center gap-3 text-center">
      <div className="font-mono text-xs tracking-[0.12em] text-muted uppercase">404</div>
      <h1 className="font-serif text-3xl text-ink">Not found</h1>
      <p className="max-w-sm text-[13px] text-muted">This local page does not exist.</p>
      <Link className="text-[13px] font-medium text-focus underline-offset-4 hover:underline" to="/">
        Back to Connections
      </Link>
    </div>
  );
}
