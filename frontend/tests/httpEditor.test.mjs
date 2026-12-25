/** 无浏览器回归单帧映射、正文格式与预览转换。 */
import test from "node:test";
import assert from "node:assert/strict";
import {
  bodyBytes,
  changeBodyFormat,
  formatJson,
  httpLayer,
  httpPreview,
} from "../src/httpEditor.ts";
import {
  convertPayload,
  mapDetailToBuilderLayers,
} from "../src/packetToBuilder.ts";

const message = httpLayer("request").http;
const payload = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
const fixture = {
  hex: "0000" + Buffer.from(payload).toString("hex") + "ff00",
  length: payload.length + 4,
  transport_payload: { offset: 2, length: payload.length },
  http: { ...message, headers: message.headers.slice(0, 1) },
  layers: [
    "Ethernet",
    "IP",
    "TCP",
    "HTTP 1",
    "HTTP Request",
    "Raw",
    "Padding",
  ].map((name) => ({ name, fields: {} })),
};

test("HTTP 与 Raw 双向转换只使用当前 TCP 载荷，排除独立的 Padding", () => {
  const mapped = mapDetailToBuilderLayers(fixture);
  assert.deepEqual(mapped.skippedLayers, []);
  assert.deepEqual(
    mapped.layers.map((l) => l.name),
    ["Ether", "IP", "TCP", "HTTP", "Padding"],
  );
  const http = mapped.layers[3];
  const raw = convertPayload(http, fixture);
  assert.equal(
    raw.fields.load,
    "GET / HTTP/1.1\\r\\nHost: example.com\\r\\n\\r\\n",
  );
  assert.deepEqual(convertPayload(raw, fixture), http);
  assert.equal(httpPreview(fixture), payload);
  assert.equal(mapped.layers[4].fields.load, "\\xff\\x00");
});

test("不完整、未识别或无效的载荷不会被强制转换", () => {
  const incomplete = { ...fixture, http: null, http_issue: "incomplete" };
  const mapped = mapDetailToBuilderLayers(incomplete);
  assert.equal(mapped.layers[3].name, "Raw");
  assert.equal(convertPayload(mapped.layers[3], incomplete), null);
  assert.equal(
    mapDetailToBuilderLayers({ ...fixture, transport_payload: null }),
    null,
  );
  assert.equal(
    convertPayload(mapped.layers[3], {
      ...fixture,
      transport_payload: { offset: 2, length: 999 },
    }),
    null,
  );
});

test("文本、JSON 与十六进制无损往返，长度按 UTF-8 字节计算", () => {
  const text = { ...message, body: "\ufeff中文\r\n\\x00" };
  const hex = changeBodyFormat(text, "hex");
  assert.equal(bodyBytes(text).length, 15);
  assert.deepEqual(changeBodyFormat(hex, "text"), text);
  assert.equal(changeBodyFormat(hex, "json").body, text.body);
  assert.equal(changeBodyFormat({ ...hex, body: "ff 00" }, "text"), null);
  assert.equal(bodyBytes({ ...hex, body: "f" }), null);
});

test("二进制响应预览不替换未知字节，不混入帧填充", () => {
  const start = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
  const binary = {
    ...fixture,
    http: { ...httpLayer("response").http, body_format: "hex", body: "ff 80" },
    hex: "0000" + Buffer.from(start).toString("hex") + "ff800000",
    transport_payload: { offset: 2, length: start.length + 2 },
  };
  assert.equal(httpPreview(binary), start + "ff 80");
  assert.ok(
    convertPayload({ name: "HTTP" }, binary).fields.load.endsWith("\\xff\\x80"),
  );
});

test("JSON 格式化保留相同键、转义字符、大整数与指数表示", () => {
  const source =
    '{"a":99999999999999999999,"a":[{},[],1.20e+5,"x, y:  z","\\\\"]}';
  const formatted = formatJson(source, true);
  assert.ok(formatted.includes("\n"));
  assert.equal(formatJson(formatted, false), source);
  assert.throws(() => formatJson('{"a":', true));
});

test("两个模板不共享可变头部", () => {
  const one = httpLayer("request");
  const two = httpLayer("request");
  one.http.headers[0].value = "changed.test";
  assert.equal(two.http.headers[0].value, "example.com");
  assert.equal(httpLayer("response").http.status, "200");
});
