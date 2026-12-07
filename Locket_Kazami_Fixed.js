// ========= KAZAMI ========= //

var res = (typeof $response !== "undefined") ? $response : null;

if (res && typeof res.body === "string") {
  $done({ body: res.body });
} else {
  $done({});
}