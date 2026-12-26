// Runs before the page is drawn, and picks the 3D version where it can work.
// The plain version is for everybody else: no script, no WebGL, or reduced motion.
if (window.WebGL2RenderingContext && !window.matchMedia("(prefers-reduced-motion: reduce)").matches && window.location.hash !== "#plain") {
  document.documentElement.classList.add("cinema");
  // If one of the page's files cannot be loaded, the plain version takes over.
  window.addEventListener("error", (event) => {
    if (event.target !== window) document.documentElement.classList.remove("cinema");
  }, true);
}
