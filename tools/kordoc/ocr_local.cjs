/* Windows 렌더러가 파이프로 보낸 PNG를 번들 안의 한국어 모델로 읽는다. */
"use strict";

const fs = require("node:fs");
const path = require("node:path");

const modelDir = path.join(__dirname, "node_modules", "@tesseract.js-data", "kor", "4.0.0_best_int");
const frameLimit = 40 * 1024 * 1024;
const wordLimit = 10_000;
const wordLength = 512;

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

// 좌표가 실제 단어와 정확히 대응할 때만 글자 단위로 나눈다.
function characterBoxes(word, value) {
  if (!Array.isArray(word.symbols) || word.symbols.map(s => s.text).join("") !== value) return null;
  const boxes = [];
  for (const symbol of word.symbols) {
    const { x0, y0, x1, y1 } = symbol.bbox;
    if (x0 < word.bbox.x0 || y0 < word.bbox.y0 || x1 > word.bbox.x1 || y1 > word.bbox.y1 ||
        x0 >= x1 || y0 >= y1) return null;
    for (const _ of symbol.text) boxes.push([x0, y0, x1, y1]);
  }
  return boxes;
}

async function recognizeWords(worker, symbols) {
  let page;
  for await (const frame of pngFrames(process.stdin)) {
    if (page) throw new Error("Expected one raster");
    let { data } = await worker.recognize(frame, {}, { blocks: true });
    if (symbols && Array.isArray(data.blocks) && !data.blocks.length && !data.text.trim()) {
      // 제목이나 짧은 문구만 있는 캡처는 문서 분할에 실패할 수 있다.
      await worker.setParameters({ tessedit_pageseg_mode: require("tesseract.js").PSM.SPARSE_TEXT });
      ({ data } = await worker.recognize(frame, {}, { blocks: true }));
    }
    if (!Array.isArray(data.blocks)) throw new Error("Missing OCR layout");
    page = [];
    let count = 0;
    for (const block of data.blocks) {
      for (const paragraph of block.paragraphs) {
        for (const line of paragraph.lines) {
          const words = [];
          for (const word of line.words) {
            const value = word.text.trim();
            if (!value) continue;
            if (++count > wordLimit || value.length > wordLength) throw new Error("OCR layout too large");
            const { x0, y0, x1, y1 } = word.bbox;
            const item = [value, [x0, y0, x1, y1]];
            if (symbols) item.push(characterBoxes(word, value));
            words.push(item);
          }
          if (words.length) page.push(words);
        }
      }
    }
    if (data.text.trim() && !page.length) throw new Error("Missing OCR coordinates");
  }
  if (!page) throw new Error("Missing raster");
  const output = JSON.stringify(page);
  if (Buffer.byteLength(output) > 2 * 1024 * 1024) throw new Error("OCR layout too large");
  process.stdout.write(output);
}

async function main() {
  const symbols = process.argv[2] === "--symbols";
  const positional = (symbols || process.argv[2] === "--words") && process.argv.length === 3;
  if (!positional && process.argv.length !== 2) throw new Error("Invalid OCR mode");
  let worker;
  try {
    const { createWorker, PSM } = require("tesseract.js");
    // 로컬 모델 폴더를 명시해 Tesseract의 CDN 및 디스크 캐시를 사용하지 않는다.
    fs.accessSync(path.join(modelDir, "kor.traineddata.gz"), fs.constants.R_OK);
    worker = await createWorker("kor", 1, { langPath: modelDir, cacheMethod: "none" });
    if (positional) await worker.setParameters({ tessedit_pageseg_mode: PSM.AUTO });
  } catch {
    if (worker) await worker.terminate();
    process.exit(25);
  }
  try {
    if (positional) {
      await recognizeWords(worker, symbols);
      return;
    }
    const pages = [];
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
