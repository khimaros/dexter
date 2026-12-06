// what a shared link carries, which lives after the `#` where a browser keeps
// it to itself: no server sees it, no referer repeats it, no access log keeps it
//
// a config, which names its apk, as json, deflated and written as base64url, because
// a config is a kilobyte of text and a qr code is only so big

export async function read(hash) {
  const body = hash.startsWith("#d=") ? hash.slice(3) : "";
  if (!body) return null;
  const bytes = atob(body.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (body.length % 4)) % 4));
  const codes = Uint8Array.from(bytes, (each) => each.charCodeAt(0));
  const made = new Blob([codes]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  return JSON.parse(await new Response(made).text());
}

export async function write(payload) {
  const body = await new Response(
    new Blob([new TextEncoder().encode(JSON.stringify(payload))]).stream()
      .pipeThrough(new CompressionStream("deflate-raw")),
  ).arrayBuffer();
  const codes = new Uint8Array(body);
  let bytes = "";
  for (const each of codes) bytes += String.fromCharCode(each);
  return "#d=" + btoa(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// a link to the page at `address` carrying `payload`, in place of whatever
// fragment the address arrived with
export async function share(address, payload) {
  return address.split("#")[0] + await write(payload);
}
