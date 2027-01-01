import { useState, type ReactNode } from "react";
import { flushSync } from "react-dom";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { cn } from "@/lib/utils";

/** The last value that was there: a sheet still shows it while it slides out. */
export function useLast<Value>(value: Value | null): Value | null {
  const [last, setLast] = useState(value);
  if (value !== null && value !== last) setLast(value);
  return value ?? last;
}

/** A sheet from the foot of the screen, as tall as its content. */
export function BottomSheet({
  open,
  title,
  description,
  onClose,
  className,
  children,
}: {
  open: boolean;
  title: string;
  description?: string;
  onClose: () => void;
  className?: string;
  children: ReactNode;
}) {
  const close = () => {
    // The back button leaves the focus in a field, which keeps what is typed
    // only once it loses it.
    flushSync(() => {
      if (document.activeElement instanceof HTMLElement)
        document.activeElement.blur();
    });
    onClose();
  };
  return (
    <Sheet open={open} onOpenChange={(next) => !next && close()}>
      <SheetContent
        side="bottom"
        className={cn(
          "phone-routing-sheet mx-auto max-h-[85dvh] max-w-xl gap-0 overflow-y-auto rounded-t-xl",
          className,
        )}
        {...(description ? {} : { "aria-describedby": undefined })}
        // A focused field would open the keyboard over the sheet.
        onOpenAutoFocus={(event) => {
          event.preventDefault();
          if (event.currentTarget instanceof HTMLElement)
            event.currentTarget.focus();
        }}
      >
        <SheetHeader className="gap-0.5 pr-14">
          <SheetTitle className="[overflow-wrap:anywhere]">{title}</SheetTitle>
          {description && <SheetDescription>{description}</SheetDescription>}
        </SheetHeader>
        {children}
      </SheetContent>
    </Sheet>
  );
}
