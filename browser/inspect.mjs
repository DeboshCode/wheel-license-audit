const MAX_WHEEL_BYTES = 64 * 1024 * 1024;
const MAX_METADATA_BYTES = 2 * 1024 * 1024;
const MAX_CENTRAL_BYTES = 8 * 1024 * 1024;
const textDecoder = new TextDecoder();
const LIMIT_ERROR = "Wheel METADATA exceeds the 2 MiB limit.";

async function read(blob, start, size) {
  if (start < 0 || size < 0 || start + size > blob.size) {
    throw new Error("The ZIP record points outside the file.");
  }
  return new DataView(await blob.slice(start, start + size).arrayBuffer());
}

function filename(view, offset, length) {
  return textDecoder.decode(new Uint8Array(view.buffer, offset, length));
}

async function findMetadata(blob) {
  const size = Math.min(blob.size, 65535 + 22);
  const tailOffset = blob.size - size;
  const tail = await read(blob, tailOffset, size);
  let eocd = size - 22;
  while (eocd >= 0) {
    if (tail.getUint32(eocd, true) === 0x06054b50 &&
        eocd + 22 + tail.getUint16(eocd + 20, true) === size) {
      break;
    }
    eocd--;
  }
  if (eocd < 0) throw new Error("This file does not have a valid ZIP directory.");

  const count = tail.getUint16(eocd + 10, true);
  if (tail.getUint16(eocd + 4, true) || tail.getUint16(eocd + 6, true) ||
      tail.getUint16(eocd + 8, true) !== count || count === 65535) {
    throw new Error("This preview supports single-volume, non-ZIP64 wheels.");
  }
  const length = tail.getUint32(eocd + 12, true);
  const offset = tail.getUint32(eocd + 16, true);
  if (length > MAX_CENTRAL_BYTES || offset + length !== tailOffset + eocd) {
    throw new Error("The ZIP directory is invalid or exceeds the preview limit.");
  }

  const central = await read(blob, offset, length);
  let cursor = 0;
  let metadata;
  for (let index = 0; index < count; index++) {
    if (cursor + 46 > length || central.getUint32(cursor, true) !== 0x02014b50) {
      throw new Error("The ZIP directory is incomplete.");
    }
    const nameSize = central.getUint16(cursor + 28, true);
    const next = cursor + 46 + nameSize + central.getUint16(cursor + 30, true) +
      central.getUint16(cursor + 32, true);
    if (next > length) throw new Error("The ZIP directory entry is incomplete.");
    const name = filename(central, cursor + 46, nameSize);
    if (/^[^/\\]+\.dist-info\/METADATA$/.test(name)) {
      if (metadata) throw new Error("The wheel contains more than one top-level METADATA entry.");
      metadata = {
        name,
        flags: central.getUint16(cursor + 8, true),
        method: central.getUint16(cursor + 10, true),
        crc: central.getUint32(cursor + 16, true),
        packed: central.getUint32(cursor + 20, true),
        size: central.getUint32(cursor + 24, true),
        localOffset: central.getUint32(cursor + 42, true),
        centralOffset: offset,
      };
    }
    cursor = next;
  }
  if (cursor !== length) throw new Error("The ZIP directory size does not match its entries.");
  if (!metadata) throw new Error("No top-level .dist-info/METADATA entry was found.");
  return metadata;
}

function crc32(bytes) {
  let crc = -1;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
    }
  }
  return (crc ^ -1) >>> 0;
}

async function metadataBytes(blob, entry) {
  if (entry.size > MAX_METADATA_BYTES) throw new Error(LIMIT_ERROR);
  // DEFLATE can add some overhead to incompressible data.
  if (entry.packed > MAX_METADATA_BYTES + 65536) {
    throw new Error("The compressed METADATA exceeds the preview limit.");
  }
  if ((entry.flags & 0x41) || ![0, 8].includes(entry.method)) {
    throw new Error("Wheel METADATA must be unencrypted and stored or DEFLATE-compressed.");
  }

  const header = await read(blob, entry.localOffset, 30);
  if (header.getUint32(0, true) !== 0x04034b50 ||
      header.getUint16(6, true) !== entry.flags ||
      header.getUint16(8, true) !== entry.method) {
    throw new Error("The local wheel header does not match the ZIP directory.");
  }
  const localNameSize = header.getUint16(26, true);
  const localName = await read(blob, entry.localOffset + 30, localNameSize);
  if (filename(localName, 0, localNameSize) !== entry.name) {
    throw new Error("The local METADATA name does not match the ZIP directory.");
  }
  const offset = entry.localOffset + 30 + localNameSize + header.getUint16(28, true);
  if (offset + entry.packed > entry.centralOffset) {
    throw new Error("Wheel METADATA extends beyond the archive data.");
  }
  const packed = blob.slice(offset, offset + entry.packed);

  let output;
  if (entry.method === 0) {
    if (entry.packed !== entry.size) throw new Error("The stored METADATA size does not match.");
    output = new Uint8Array(await packed.arrayBuffer());
  } else {
    let decompressor;
    try {
      decompressor = new DecompressionStream("deflate-raw");
    } catch {
      throw new Error("This browser cannot decompress wheels. Try a current browser or the CLI.");
    }
    let position = 0;
    // Bound the amount the inflater can expand before the consumer checks its size.
    const stream = new ReadableStream({
      async pull(controller) {
        const end = Math.min(position + 1024, packed.size);
        controller.enqueue(new Uint8Array(await packed.slice(position, end).arrayBuffer()));
        position = end;
        if (position === packed.size) controller.close();
      },
    });
    const reader = stream.pipeThrough(decompressor).getReader();
    output = new Uint8Array(entry.size);
    let written = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (written + value.length > output.length) {
          throw new Error("The decompressed METADATA exceeds the declared size.");
        }
        output.set(value, written);
        written += value.length;
      }
    } finally {
      await reader.cancel();
    }
    if (written !== entry.size) throw new Error("The decompressed METADATA size does not match.");
  }
  if (crc32(output) !== entry.crc) throw new Error("The METADATA checksum does not match.");
  return output;
}

function parseMetadata(bytes) {
  const lines = textDecoder.decode(bytes).replace(/\r\n/g, "\n").split("\n");
  const headers = new Map();
  let active;
  for (const line of lines) {
    if (!line) break;
    if (/^[ \t]/.test(line) && active) {
      const values = headers.get(active);
      values[values.length - 1] += " " + line.trim();
      continue;
    }
    const header = /^([A-Za-z][A-Za-z0-9-]*):[ \t]*(.*)$/.exec(line);
    if (!header) throw new Error("Wheel METADATA contains an invalid header.");
    active = header[1].toLowerCase();
    if (!headers.has(active)) headers.set(active, []);
    headers.get(active).push(header[2].trim());
  }
  function single(key) {
    const values = headers.get(key) ?? [];
    if (values.length > 1) throw new Error(`Wheel METADATA repeats ${key}.`);
    return values[0] || "";
  }
  const name = single("name");
  const version = single("version");
  if (!name || !version) throw new Error("Wheel METADATA needs a name and a version.");
  return {
    name,
    version,
    expression: single("license-expression"),
    classifiers: (headers.get("classifier") ?? []).filter(value => value.startsWith("License ::")),
    legacy: single("license"),
    licenseFiles: headers.get("license-file") ?? [],
  };
}

export async function inspectWheel(file) {
  if (!/\.whl$/i.test(file.name)) throw new Error("Choose a Python wheel with a .whl extension.");
  if (file.size > MAX_WHEEL_BYTES) throw new Error("Choose a wheel up to 64 MiB or use the CLI.");
  if (!globalThis.crypto?.subtle) throw new Error("Open this page over HTTPS to compute SHA-256.");
  const entry = await findMetadata(file);
  const metadata = parseMetadata(await metadataBytes(file, entry));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", await file.arrayBuffer()));
  const sha256 = Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
  return { ...metadata, sha256 };
}

function showValue(id, value) {
  document.getElementById(id).textContent = value;
}

function preview(value) {
  const safe = value.replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, " ");
  return safe.length > 1000 ? safe.slice(0, 1000) + "…" : safe;
}

if (typeof document !== "undefined") {
  const input = document.getElementById("wheel-file");
  const status = document.getElementById("wheel-status");
  const details = document.getElementById("wheel-details");
  let selection = 0;
  input.addEventListener("change", async () => {
    const file = input.files[0];
    const current = ++selection;
    details.hidden = true;
    status.classList.remove("warning");
    status.textContent = file ? "Reading wheel metadata…" : "Waiting for a .whl file.";
    if (!file) return;
    try {
      const data = await inspectWheel(file);
      if (current !== selection) return;
      showValue("wheel-package", preview(data.name) + " " + preview(data.version));
      showValue("wheel-expression", preview(data.expression) || "No expression declared");
      showValue("wheel-classifiers", preview(data.classifiers.join("\n")) || "None declared");
      showValue("wheel-legacy", preview(data.legacy) || "None declared");
      showValue("wheel-license-files", preview(data.licenseFiles.join("\n")) || "None declared");
      showValue("wheel-hash", data.sha256);
      details.hidden = false;
      status.textContent = "Read " + preview(file.name);
    } catch (error) {
      if (current !== selection) return;
      status.classList.add("warning");
      status.textContent = "Could not read the wheel. " + error.message;
    }
  });
}
