import { useEffect, useId, useRef, type ReactNode } from "react";
import { XIcon } from "lucide-react";
import { useBackToClose } from "./back-stack";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/**
 * A shadcn/ui-styled dialog built on the native <dialog> element.
 *
 * The native element is kept deliberately: showModal() provides the top
 * layer, inert background and Escape handling without a portal, so dialogs
 * still render in static markup, and the tray and quit flows can find open
 * dialogs through `dialog[open]` and their `aria-busy` state.
 */
export function Modal({
  title,
  children,
  onClose,
  busy = false,
  className,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  busy?: boolean;
  className?: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useBackToClose(true, () => {
    if (!busy) onClose();
  });
  useEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    // React's autoFocus runs while the dialog is still closed (not focusable),
    // and showModal() then focuses the first control (Close). Controls present
    // when the dialog opens mark their initial focus with data-autofocus.
    dialog.querySelector<HTMLElement>("[data-autofocus]")?.focus();
    return () => dialog.close();
  }, []);
  return (
    <dialog
      ref={ref}
      className={cn(
        "modal fixed top-(--inset-top) right-(--inset-right) bottom-(--inset-bottom) left-(--inset-left) m-auto max-h-[calc(100dvh-2rem-var(--inset-top)-var(--inset-bottom))] w-[calc(100%-2rem-var(--inset-left)-var(--inset-right))] max-w-lg scroll-pb-24 overflow-y-auto rounded-xl border bg-card p-0 text-card-foreground shadow-[var(--shadow-dialog)]",
        className,
      )}
      aria-labelledby={titleId}
      aria-busy={busy}
      onCancel={(e) => {
        e.preventDefault();
        if (!busy) onClose();
      }}
    >
      <div className="flex items-start justify-between gap-4 px-6 pt-5">
        <h2
          id={titleId}
          className="pt-1 text-lg leading-tight font-semibold tracking-tight"
        >
          {title}
        </h2>
        <Button
          variant="ghost"
          size="icon-sm"
          className="-mr-2 text-muted-foreground"
          aria-label="Close dialog"
          onClick={onClose}
          disabled={busy}
        >
          <XIcon />
        </Button>
      </div>
      <div className="grid gap-4 px-6 pt-3 pb-6">{children}</div>
    </dialog>
  );
}

/** Lead paragraph under a dialog title. */
export function ModalDescription({
  className,
  ...props
}: React.ComponentProps<"p">) {
  return (
    <p
      className={cn("text-sm leading-relaxed text-muted-foreground", className)}
      {...props}
    />
  );
}

/**
 * Action row at the end of a dialog, primary action last. It stays in view
 * while a long dialog scrolls, if its parent is a flex column: a grid would
 * hold it in its own row.
 */
export function ModalFooter({
  className,
  ...props
}: React.ComponentProps<"div">) {
  return (
    <div
      className={cn(
        "sticky bottom-0 z-10 -mx-6 mt-2 -mb-6 flex flex-col-reverse gap-2 border-t bg-card bg-linear-to-b from-muted/60 to-muted/60 px-6 py-4 sm:flex-row sm:justify-end",
        className,
      )}
      {...props}
    />
  );
}
