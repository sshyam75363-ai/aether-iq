(function () {
  // Create full-screen canvas behind the UI
  const canvas = document.createElement("canvas");
  canvas.id = "mathBgCanvas";
  Object.assign(canvas.style, {
    position: "fixed",
    inset: "0",
    width: "100vw",
    height: "100vh",
    zIndex: "-1",
    pointerEvents: "none",
  });

  // Push existing .bg-animated layer behind the canvas so symbols stay visible
  const existingBg = document.querySelector(".bg-animated");
  if (existingBg) existingBg.style.zIndex = "-2";
  document.body.prepend(canvas);

  const ctx = canvas.getContext("2d");
  const symbols = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9",
    "+", "−", "×", "÷", "%", "=", "∑", "π", "Δ", "√", "∞"
  ];
  const colors = [
    "rgba(34, 211, 238, ",   // Cyan (AetherIQ theme)
    "rgba(129, 140, 248, ",  // Indigo
    "rgba(148, 163, 184, "   // Soft Slate
  ];

  let particles = [];
  const COUNT = 55;

  function resize() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
  }

  function createParticle(startAtBottom = false) {
    return {
      text: symbols[Math.floor(Math.random() * symbols.length)],
      x: Math.random() * canvas.width,
      y: startAtBottom ? canvas.height + 30 : Math.random() * canvas.height,
      size: 14 + Math.random() * 20,
      speedY: 0.35 + Math.random() * 0.75,
      swayAmp: 0.2 + Math.random() * 0.5,
      swayPhase: Math.random() * Math.PI * 2,
      angle: (Math.random() - 0.5) * 0.6,
      spin: (Math.random() - 0.5) * 0.004,
      opacity: 0.12 + Math.random() * 0.22,
      color: colors[Math.floor(Math.random() * colors.length)]
    };
  }

  function init() {
    resize();
    particles = Array.from({ length: COUNT }, () => createParticle(false));
  }

  function animate() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    for (let i = 0; i < particles.length; i++) {
      const p = particles[i];
      p.y -= p.speedY;
      p.swayPhase += 0.015;
      p.x += Math.sin(p.swayPhase) * p.swayAmp;
      p.angle += p.spin;

      // Respawn at the bottom once it drifts off the top
      if (p.y < -40) {
        particles[i] = createParticle(true);
        continue;
      }

      ctx.save();
      ctx.translate(p.x, p.y);
      ctx.rotate(p.angle);
      ctx.font = `600 ${p.size}px "Segoe UI", system-ui, sans-serif`;
      ctx.fillStyle = `${p.color}${p.opacity})`;
      ctx.fillText(p.text, 0, 0);
      ctx.restore();
    }

    requestAnimationFrame(animate);
  }

  window.addEventListener("resize", resize);
  init();
  animate();
})();