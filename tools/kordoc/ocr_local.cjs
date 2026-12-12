/* Windows 렌더러가 파이프로 보낸 PNG를 번들 안의 한국어 모델로 읽는다. */
"use strict";

const fs = require("node:fs");
const path = require("node:path");

const modelDir = path.join(__dirname, "node_modules", "@tesseract.js-data", "kor", "4.0.0_best_int");
const frameLimit = 40 * 1024 * 1024;

async function* pngFrames(input) {
  // 한 프레임씩 메모리에 올린다. 0의 길이 표시는 모든 페이지가 성공했음을 뜻한다.
  const header = Buffer.alloc(4);
  let frame = header;
  let used = 0;
  let completed = false;
  for await (const chunk of input) {
    let offset = 0;
    while (offset < chunk.length) {
      if (completed) throw new Error("Trailing raster data");
      const size = Math.min(chunk.length - offset, frame.length - used);
      chunk.copy(frame, used, offset, offset + size);
      used += size;
      offset += size;
      if (used !== frame.length) continue;
      if (frame === header) {
        const length = header.readUInt32LE();
        if (length > frameLimit) throw new Error("Raster too large");
        if (length === 0) completed = true;
        else frame = Buffer.alloc(length);
      } else {
        yield frame;
        frame = header;
      }
      used = 0;
    }
  }
  if (!completed) throw new Error("Incomplete raster data");
}

async function main() {
  let worker;
  try {
    const { createWorker } = require("tesseract.js");
    // 로컬 모델 폴더를 명시해 Tesseract의 CDN 및 디스크 캐시를 사용하지 않는다.
    fs.accessSync(path.join(modelDir, "kor.traineddata.gz"), fs.constants.R_OK);
    worker = await createWorker("kor", 1, { langPath: modelDir, cacheMethod: "none" });
  } catch {
    process.exit(25);
  }
  const pages = [];
  try {
    for await (const frame of pngFrames(process.stdin)) {
      const { data } = await worker.recognize(frame);
      const text = data.text.trim();
      if (!text) {
        process.exitCode = 23;
        return;
      }
      pages.push(text);
    }
    if (pages.length) process.stdout.write(pages.join("\n\n"));
    else process.exitCode = 23;
  } finally {
    await worker.terminate();
  }
}

main().catch(() => { process.exitCode = 22; });
