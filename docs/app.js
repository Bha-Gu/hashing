import init, { Md5Hasher, Sha1Hasher } from "./pkg/hashing.js";

const input = document.querySelector("#input");
const md5_output = document.querySelector("#md5-output");
const sha1_output = document.querySelector("#sha1-output");
const byteCount = document.querySelector("#byte-count");

const clearButton = document.querySelector("#clear");
const md5_copyButton = document.querySelector("#md5-copy");
const sha1_copyButton = document.querySelector("#sha1-copy");

await init();

function updateHash() {
  const bytes = new TextEncoder().encode(input.value);

  byteCount.textContent = `${bytes.length} bytes`;

  const md5_hasher = new Md5Hasher();
  md5_hasher.insert(bytes);

  const md5_hash = md5_hasher.finalize();

  md5_output.textContent = md5_hash.as_str();

  const sha1_hasher = new Sha1Hasher();
  sha1_hasher.insert(bytes);

  const sha1_hash = sha1_hasher.finalize();

  sha1_output.textContent = sha1_hash.as_str();
}

input.addEventListener("input", updateHash);

clearButton.addEventListener("click", () => {
  input.value = "";
  updateHash();
});

md5_copyButton.addEventListener("click", async () => {
  await navigator.clipboard.writeText(md5_output.textContent);

  md5_copyButton.textContent = "Copied!";

  setTimeout(() => {
    md5_copyButton.textContent = "Copy";
  }, 1000);
});

sha1_copyButton.addEventListener("click", async () => {
  await navigator.clipboard.writeText(sha1_output.textContent);

  sha1_copyButton.textContent = "Copied!";

  setTimeout(() => {
    sha1_copyButton.textContent = "Copy";
  }, 1000);
});

updateHash();
