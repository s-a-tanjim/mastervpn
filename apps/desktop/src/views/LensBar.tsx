import { useState } from "react";
import { ChevronRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

/** The same map by where traffic goes, or by who answers names. */
export type Lens = "traffic" | "dns";

const LENSES: Array<{ lens: Lens; label: string }> = [
  { lens: "traffic", label: "Traffic" },
  { lens: "dns", label: "DNS" },
];
const LENS_KEY = "mastervpn.routingLens";

/** The lens in use; remembered. */
export function useLens(): [Lens, (lens: Lens) => void] {
  const [lens, setLens] = useState<Lens>(() => {
    try {
      return localStorage.getItem(LENS_KEY) === "dns" ? "dns" : "traffic";
    } catch {
      return "traffic";
    }
  });
  return [
    lens,
    (next) => {
      try {
        localStorage.setItem(LENS_KEY, next);
      } catch {
        // Storage is optional; the lens still changes.
      }
      setLens(next);
    },
  ];
}

/** One step of the answer: `Matched by Work`, or a bare state. */
export type Step = { label?: string; value: string; tag?: string };
export type WhereLine = { tags: string[]; steps: Step[] } | { problem: string };

/** The graph's header: the lens switch, and one question for both lenses. */
export function LensBar({
  lens,
  onLens,
  question,
  onQuestion,
  line,
}: {
  lens: Lens;
  onLens: (lens: Lens) => void;
  question: string;
  onQuestion: (text: string) => void;
  /** Null while nothing is asked. */
  line: WhereLine | null;
}) {
  return (
    <div className="routing-lens">
      <div
        role="group"
        aria-label="Show on the map"
        className="inline-flex shrink-0 items-center gap-0.5 rounded-lg bg-muted p-[3px]"
      >
        {LENSES.map(({ lens: choice, label }) => (
          <Button
            key={choice}
            variant="ghost"
            size="sm"
            aria-pressed={lens === choice}
            onClick={() => onLens(choice)}
            className={cn(
              "h-7 px-2.5 text-muted-foreground hover:bg-transparent",
              lens === choice &&
                "bg-background text-foreground shadow-sm hover:bg-background dark:bg-input dark:hover:bg-input",
            )}
          >
            {label}
          </Button>
        ))}
      </div>
      <Input
        type="search"
        aria-label="Where does this go?"
        placeholder="Where does this go? teams.example.com"
        className="h-8 min-w-0 flex-1"
        maxLength={2048}
        spellCheck={false}
        autoComplete="off"
        value={question}
        onChange={(event) => onQuestion(event.target.value)}
      />
      <p className="routing-answer" role="status">
        {line &&
          ("problem" in line ? (
            line.problem
          ) : (
            <>
              {line.steps.map(({ label, value, tag }, index) => (
                <span key={index}>
                  {index > 0 && (
                    <>
                      <ChevronRight size={12} aria-hidden="true" />
                      <span className="sr-only">, </span>
                    </>
                  )}
                  {label && <>{label} </>}
                  <strong>{value}</strong>
                  {tag && (
                    <>
                      {" "}
                      <span className="routing-tag">{tag}</span>
                    </>
                  )}
                </span>
              ))}
              {line.tags.map((tag) => (
                <span key={tag} className="routing-tag">
                  {tag}
                </span>
              ))}
            </>
          ))}
      </p>
    </div>
  );
}
