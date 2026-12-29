import init, { Md5Hasher } from "./pkg/hashing.js";

const input = document.querySelector("#input");
const output = document.querySelector("#output");
const byteCount = document.querySelector("#byte-count");

const clearButton = document.querySelector("#clear");
const copyButton = document.querySelector("#copy");

await init();

function updateHash() {
  const bytes = new TextEncoder().encode(input.value);

  byteCount.textContent = `${bytes.length} bytes`;

  const hasher = new Md5Hasher();
  hasher.insert(bytes);

  const hash = hasher.finalize();

  output.textContent = hash.as_str();
}

input.addEventListener("input", updateHash);

clearButton.addEventListener("click", () => {
  input.value = "";
  updateHash();
});

copyButton.addEventListener("click", async () => {
  await navigator.clipboard.writeText(output.textContent);

  copyButton.textContent = "Copied!";

  setTimeout(() => {
    copyButton.textContent = "Copy";
  }, 1000);
});

updateHash();
