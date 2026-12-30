/**
 * Refuses whatever is dropped on the window where nothing takes it: a web view
 * would open the file or address in place of the app.
 */
export function refuseDrops(target: EventTarget): void {
  target.addEventListener("dragover", (event) => {
    // The import's drop zone has taken it.
    if (event.defaultPrevented) return;
    event.preventDefault();
    const { dataTransfer } = event as DragEvent;
    if (dataTransfer) dataTransfer.dropEffect = "none";
  });
  target.addEventListener("drop", (event) => event.preventDefault());
}
