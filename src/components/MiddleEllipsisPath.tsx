export interface MiddleEllipsisPathProps {
  path: string;
  maxChars?: number;
  className?: string;
}

function splitPathSegments(path: string): { prefix: string; leaf: string } {
  if (!path) {
    return { prefix: "", leaf: "" };
  }
  const trimmedEnd = path.replace(/[\\/]+$/, "");
  if (!trimmedEnd) {
    return { prefix: "", leaf: path };
  }
  const trailing = path.slice(trimmedEnd.length);
  const lastBackslash = trimmedEnd.lastIndexOf("\\");
  const lastSlash = trimmedEnd.lastIndexOf("/");
  const sepIdx = Math.max(lastBackslash, lastSlash);
  if (sepIdx <= 0) {
    return { prefix: "", leaf: path };
  }
  return {
    prefix: trimmedEnd.slice(0, sepIdx),
    leaf: trimmedEnd.slice(sepIdx) + trailing,
  };
}

export function MiddleEllipsisPath({
  path,
  maxChars: _maxChars,
  className = "",
}: MiddleEllipsisPathProps) {
  void _maxChars;
  const { prefix, leaf } = splitPathSegments(path);

  return (
    <span
      title={path}
      className={`font-mono-code inline-flex max-w-full min-w-0 items-baseline overflow-hidden align-bottom text-[12px] ${className}`}
      style={{ color: "var(--ink-2)" }}
    >
      {prefix ? (
        <>
          <span className="sr-only select-none">{path}</span>
          <span aria-hidden="true" className="min-w-0 truncate">
            {prefix}
          </span>
          <span aria-hidden="true" className="shrink-0 whitespace-nowrap">
            {leaf}
          </span>
        </>
      ) : (
        <span className="min-w-0 truncate">{leaf}</span>
      )}
    </span>
  );
}
