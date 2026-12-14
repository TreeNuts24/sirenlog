import { inlineParts, parseMarkdown } from "@/lib/siren/markdown";

export function MarkdownView({ source }: { source: string }) {
  const blocks = parseMarkdown(source);
  return (
    <div className="space-y-2 text-sm">
      {blocks.map((block, index) => {
        if (block.type === "code") {
          return (
            <pre key={index} className="mono overflow-x-auto rounded-sm bg-bg p-3 text-xs">
              {block.text}
            </pre>
          );
        }
        if (block.type === "h") {
          const Tag = block.level === 1 ? "h1" : block.level === 2 ? "h2" : "h3";
          return (
            <Tag key={index} className="font-semibold">
              {inline(block.text)}
            </Tag>
          );
        }
        if (block.type === "table") {
          return (
            <table key={index} className="w-full table-fixed text-left text-sm">
              <tbody>
                {block.rows.map((row) => (
                  <tr key={row.join("|")}>
                    {row.map((cell, cellIndex) => (
                      <td
                        key={`${cell}-${cellIndex}`}
                        className="border border-border px-1 break-words"
                      >
                        {inline(cell)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          );
        }
        if (block.type === "quote")
          return (
            <blockquote key={index} className="border-l-2 border-border pl-3 text-muted">
              {inline(block.text)}
            </blockquote>
          );
        if (block.type === "ul") {
          return (
            <ul key={index} className="list-disc pl-5">
              {block.items.map((item) => (
                <li key={item}>{inline(item)}</li>
              ))}
            </ul>
          );
        }
        if (block.type === "ol") {
          return (
            <ol key={index} className="list-decimal pl-5">
              {block.items.map((item) => (
                <li key={item}>{inline(item)}</li>
              ))}
            </ol>
          );
        }
        return <p key={index}>{inline(block.text)}</p>;
      })}
    </div>
  );
}

function inline(text: string) {
  return inlineParts(text).map((part, index) => {
    if (part.type === "code")
      return (
        <code key={index} className="mono text-xs">
          {part.text}
        </code>
      );
    if (part.type === "strong") return <strong key={index}>{part.text}</strong>;
    if (part.type === "em") return <em key={index}>{part.text}</em>;
    if (part.type === "link" && part.href) {
      return (
        <a
          key={index}
          href={part.href}
          rel="noopener noreferrer"
          className="hit inline-flex items-center text-accent underline"
        >
          {part.text}
        </a>
      );
    }
    return <span key={index}>{part.text}</span>;
  });
}
