import { useEffect, useRef, useState } from "react";
import { Check, Copy } from "lucide-react";
import { backend, errorMessage, isDesktop } from "./bridge";
import { Button } from "@/components/ui/button";

/** Copies the allowlisted diagnostics JSON, for pasting into a bug report. */
export function CopyDiagnostics() {
  const [state, setState] = useState<"idle" | "busy" | "copied">("idle");
  const [error, setError] = useState("");
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);

  async function copy() {
    setState("busy");
    setError("");
    try {
      await writeClipboard(backend.diagnosticsReport());
      setState("copied");
      clearTimeout(timer.current);
      timer.current = setTimeout(() => setState("idle"), 2000);
    } catch (err) {
      setState("idle");
      setError(errorMessage(err));
    }
  }

  return (
    <Button
      variant="outline"
      size="sm"
      disabled={!isDesktop() || state === "busy"}
      title={error || undefined}
      aria-describedby={error ? "copy-diagnostics-error" : undefined}
      onClick={() => void copy()}
    >
      {state === "copied" ? <Check /> : <Copy />}
      {state === "copied" ? "Copied" : "Copy diagnostics"}
      {error && (
        <span id="copy-diagnostics-error" role="alert" className="sr-only">
          {error}
        </span>
      )}
    </Button>
  );
}

/**
 * WebKit only lets a page write the clipboard during the click itself, so the
 * pending text goes in as a promise; elsewhere it is written once it arrives.
 */
export async function writeClipboard(text: Promise<string>) {
  const clipboard = navigator.clipboard;
  if (clipboard?.write && typeof ClipboardItem !== "undefined") {
    try {
      await clipboard.write([
        new ClipboardItem({
          "text/plain": text.then((t) => new Blob([t], { type: "text/plain" })),
        }),
      ]);
      return;
    } catch {
      /* Fall through: some engines refuse promised items. */
    }
  }
  const content = await text;
  if (clipboard?.writeText) {
    try {
      await clipboard.writeText(content);
      return;
    } catch {
      /* Fall through to the selection copy. */
    }
  }
  const area = document.createElement("textarea");
  area.value = content;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.append(area);
  area.select();
  const copied = document.execCommand("copy");
  area.remove();
  if (!copied) throw new Error("The clipboard is unavailable.");
}
