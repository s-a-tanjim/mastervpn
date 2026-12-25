/** What a canvas gives: four bytes for each pixel. */
type Pixels = Pick<ImageData, "width" | "height" | "data">;

/** The longer side that a photo is reduced to: a dense code stays readable. */
const MAX_SIDE = 1600;
/** For an image that is hard to read; an ordinary one takes milliseconds. */
const DECODE_MS = 400;

/** The text of the QR code in the image, or null without a readable one. */
export async function decodeQr(pixels: Pixels): Promise<string | null> {
  // Only phones scan, so nothing else loads the decoder.
  const { decodeQR } = await import("qr/decode.js");
  try {
    return decodeQR(pixels, { timeLimit: DECODE_MS });
  } catch {
    return null;
  }
}

/** The same for an image file, also null for one that is no image. */
export async function readQrImage(file: File): Promise<string | null> {
  const pixels = await reducedPixels(file).catch(() => null);
  return pixels && decodeQr(pixels);
}

async function reducedPixels(file: File): Promise<Pixels | null> {
  const bitmap = await createImageBitmap(file);
  try {
    const scale = Math.min(1, MAX_SIDE / Math.max(bitmap.width, bitmap.height));
    const width = Math.max(1, Math.round(bitmap.width * scale));
    const height = Math.max(1, Math.round(bitmap.height * scale));
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext("2d", { willReadFrequently: true });
    if (!context) return null;
    context.imageSmoothingQuality = "high";
    context.drawImage(bitmap, 0, 0, width, height);
    return context.getImageData(0, 0, width, height);
  } finally {
    bitmap.close();
  }
}
