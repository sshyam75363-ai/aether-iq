(function initGlobalAetherSymbols() {
  function mountSymbols() {
    if (document.getElementById("aetherBgSymbols")) return;

    const layer = document.createElement("div");
    layer.id = "aetherBgSymbols";
    layer.setAttribute("aria-hidden", "true");
    layer.style.position = "fixed";
    layer.style.inset = "0";
    layer.style.zIndex = "0";
    layer.style.pointerEvents = "none";
    layer.style.overflow = "hidden";

    const symbols = ["📊", "📈", "∑", "%", "₹", "$", "◈", "⬡", "↗", "⚡"];

    for (let i = 0; i < 24; i++) {
      const span = document.createElement("span");
      span.className = "aether-global-symbol";
      span.textContent = symbols[i % symbols.length];

      const isCyan = i % 2 === 0;
      span.style.color = isCyan ? "#38bdf8" : "#818cf8";
      span.style.textShadow = isCyan
        ? "0 0 14px rgba(56, 189, 248, 0.55)"
        : "0 0 14px rgba(129, 140, 248, 0.55)";
      span.style.left = `${(i * 4.2 + Math.random() * 4) % 96}%`;
      span.style.fontSize = `${16 + (i % 4) * 5}px`;
      span.style.animationDuration = `${12 + (i % 7) * 2.5}s`;
      span.style.animationDelay = `-${(i * 1.7) % 14}s`;

      layer.appendChild(span);
    }

    document.body.prepend(layer);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mountSymbols);
  } else {
    mountSymbols();
  }
})();
