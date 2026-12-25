// xterm.js writes <style> elements and style="" attributes, which this app's CSP refuses. The same
// rules set through the CSS object model are allowed, so its two ways in are redirected there and
// the policy stays as it is. Loaded only with the terminal page; nothing else here makes <style>.
const setAttribute = Element.prototype.setAttribute;
Element.prototype.setAttribute = function (name: string, value: string) {
  if (name === "style" && this instanceof HTMLElement) this.style.cssText = value;
  else setAttribute.call(this, name, value);
};

const createElement = document.createElement.bind(document);
document.createElement = ((tag: string, options?: ElementCreationOptions) => {
  if (String(tag).toLowerCase() !== "style") return createElement(tag, options);
  const el = createElement("template"); // stands in for the <style>: never shown, holds no text
  const sheet = new CSSStyleSheet();
  document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
  let text = "";
  const css = { get: () => text, set: (v: string) => void ((text = v ?? ""), sheet.replaceSync(text)) };
  Object.defineProperties(el, { textContent: css, innerText: css, sheet: { value: sheet } });
  el.remove = () => {
    document.adoptedStyleSheets = document.adoptedStyleSheets.filter((s) => s !== sheet);
    Element.prototype.remove.call(el);
  };
  return el;
}) as typeof document.createElement;
