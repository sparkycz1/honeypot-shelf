// Boots Swagger UI against this app's own OpenAPI schema. Kept as its own
// file (not inlined in api_docs.html) because this app's CSP forbids
// inline scripts — see app/web/routes/api_docs.py.
window.addEventListener("DOMContentLoaded", function () {
  var mount = document.getElementById("swagger-ui");
  // Swagger UI's own dark palette hangs off `html.dark-mode`. The standalone
  // top bar used to set that class; without it, follow the app's theme.
  var root = document.documentElement;
  root.classList.toggle("dark-mode", root.dataset.theme !== "light");
  window.ui = SwaggerUIBundle({
    url: mount.dataset.openapiUrl,
    dom_id: "#swagger-ui",
    // BaseLayout, not the standalone preset's StandaloneLayout: that one only
    // adds Swagger's own top bar (its logo and an "Explore" box for loading
    // some other spec URL), and the logo is an SVG with an inline <style>
    // element that this app's CSP (style-src 'self') refuses.
    presets: [SwaggerUIBundle.presets.apis],
    layout: "BaseLayout",
    // No third-party spec validator call (validator.swagger.io) — this is
    // an internal admin tool's API shape, not something to hand to an
    // outside service, and it would be silently blocked by connect-src
    // 'self' anyway.
    validatorUrl: null,
    docExpansion: "list",
    persistAuthorization: true,
  });
});
