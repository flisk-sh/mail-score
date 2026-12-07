// Draws public/og.png and public/apple-touch-icon.png (an envelope) with no image library. Run: bun scripts/images.ts
import { deflateSync } from "node:zlib";

type Rect = [x: number, y: number, w: number, h: number, rgb: number];

function crc(bytes: Uint8Array): number {
	let c = ~0;
	for (const byte of bytes) {
		c ^= byte;
		for (let i = 0; i < 8; i++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
	}
	return ~c >>> 0;
}

function chunk(type: string, data: Uint8Array): Buffer {
	const body = Buffer.concat([Buffer.from(type), data]);
	const out = Buffer.alloc(body.length + 8);
	out.writeUInt32BE(data.length, 0);
	body.copy(out, 4);
	out.writeUInt32BE(crc(body), out.length - 4);
	return out;
}

function png(width: number, height: number, rects: Rect[]): Buffer {
	const raw = Buffer.alloc(height * (width * 3 + 1));
	for (const [x, y, w, h, rgb] of rects)
		for (let row = y; row < y + h; row++)
			for (let col = x; col < x + w; col++)
				raw.writeUIntBE(rgb, row * (width * 3 + 1) + 1 + col * 3, 3);
	const header = Buffer.alloc(13);
	header.writeUInt32BE(width, 0);
	header.writeUInt32BE(height, 4);
	header.set([8, 2, 0, 0, 0], 8);
	return Buffer.concat([
		Buffer.from([0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10]),
		chunk("IHDR", header),
		chunk("IDAT", deflateSync(raw)),
		chunk("IEND", new Uint8Array()),
	]);
}

/** An envelope: white card with a flap drawn as steps. */
function envelope(x: number, y: number, w: number, h: number): Rect[] {
	const out: Rect[] = [[x, y, w, h, 0xffffff]];
	const steps = 40;
	const sw = Math.floor(w / 2 / steps);
	const sh = Math.floor(h / 2 / steps);
	for (let i = 0; i < steps; i++) {
		out.push([x + i * sw, y + i * sh, sw, sh * 3, 0x1d4ed8]);
		out.push([x + w - (i + 1) * sw, y + i * sh, sw, sh * 3, 0x1d4ed8]);
	}
	return out;
}

await Bun.write("public/og.png", png(1200, 630, [[0, 0, 1200, 630, 0x1d4ed8], ...envelope(240, 100, 720, 430)]));
await Bun.write("public/apple-touch-icon.png", png(180, 180, [[0, 0, 180, 180, 0x1d4ed8], ...envelope(10, 42, 160, 96)]));
