/**
 * Helpers for asserting on static markup without depending on styling
 * classes: find a button by its visible text, or an element by its role.
 */

function text(html: string): string {
  return html
    .replace(/<[^>]*>/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

/** The opening tag of the one button whose visible text is `label`. */
export function buttonTag(html: string, label: string): string {
  const tags = [...html.matchAll(/<button\b[^>]*>([\s\S]*?)<\/button>/g)]
    .filter((match) => text(match[1]) === label)
    .map((match) => match[0].slice(0, match[0].indexOf(">") + 1));
  if (tags.length !== 1)
    throw new Error(`Expected one "${label}" button, found ${tags.length}`);
  return tags[0];
}

/** Opening tags of every element with the given ARIA role. */
export function roleTags(html: string, role: string): string[] {
  return [
    ...html.matchAll(new RegExp(`<[a-z]+\\b[^>]*\\brole="${role}"[^>]*>`, "g")),
  ].map((match) => match[0]);
}
