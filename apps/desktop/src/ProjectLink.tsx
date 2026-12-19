import { useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { errorMessage, isDesktop } from "./bridge";
import { Button } from "@/components/ui/button";

/** Keep in step with `repository` in the root Cargo.toml (project-link.test). */
export const repositoryUrl = "https://github.com/s-a-tanjim/mastervpn";

export type ProjectPage = "repository" | "newIssue";
export const projectPages: Record<ProjectPage, string> = {
  repository: repositoryUrl,
  newIssue: `${repositoryUrl}/issues/new`,
};

/**
 * A link to the project on GitHub. The desktop window cannot open URLs
 * itself, so there it asks the app to open the named page in the browser.
 */
export function ProjectLink({
  page,
  label,
  variant = "outline",
  size = "sm",
  className,
  children,
}: {
  page: ProjectPage;
  /** Accessible name when the children are only an icon. */
  label?: string;
  variant?: "outline" | "ghost";
  size?: "sm" | "icon-sm" | "icon-xs";
  className?: string;
  children: ReactNode;
}) {
  const [error, setError] = useState("");
  return (
    <Button
      asChild
      variant={variant}
      size={size}
      className={className}
      title={error || label}
    >
      <a
        href={projectPages[page]}
        target="_blank"
        rel="noreferrer"
        aria-label={label}
        onClick={(event) => {
          if (!isDesktop()) return;
          event.preventDefault();
          setError("");
          invoke("open_project_page", { page }).catch((err: unknown) =>
            setError(errorMessage(err)),
          );
        }}
      >
        {children}
        {error && (
          <span role="alert" className="sr-only">
            {error}
          </span>
        )}
      </a>
    </Button>
  );
}
