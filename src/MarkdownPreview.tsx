import { useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { Check, Code, Copy, Eye } from "lucide-react";

interface MarkdownPreviewProps {
  content: string;
  className?: string;
}

/** Renders Markdown content with a Preview / Raw toggle and Copy button. */
export function MarkdownPreview({ content, className = "" }: MarkdownPreviewProps) {
  const [showRaw, setShowRaw] = useState(false);
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard errors in restricted contexts
    }
  };

  return (
    <div className={`md-preview-wrap ${className}`.trim()}>
      <div className="md-preview-toolbar">
        <div className="md-preview-tabs">
          <button
            type="button"
            className={`md-tab-btn ${!showRaw ? "active" : ""}`}
            onClick={() => setShowRaw(false)}
            title="Rendered Markdown preview"
          >
            <Eye size={13} /> Preview
          </button>
          <button
            type="button"
            className={`md-tab-btn ${showRaw ? "active" : ""}`}
            onClick={() => setShowRaw(true)}
            title="Raw Markdown source"
          >
            <Code size={13} /> Raw
          </button>
        </div>
        <button
          type="button"
          className="md-copy-btn"
          onClick={handleCopy}
          title="Copy Markdown"
        >
          {copied ? <Check size={13} /> : <Copy size={13} />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>

      {showRaw ? (
        <pre className="md-raw-text">{content}</pre>
      ) : (
        <div className="md-body">
          <ReactMarkdown
            remarkPlugins={[remarkGfm]}
            components={{
              a: ({ node: _node, ...props }) => (
                <a {...props} target="_blank" rel="noopener noreferrer" />
              ),
            }}
          >
            {content}
          </ReactMarkdown>
        </div>
      )}
    </div>
  );
}
