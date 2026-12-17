// The server sends a bounded snapshot. Reveal older entries without
// moving the reader's position when new events arrive.
if ("IntersectionObserver" in window) {
  const observer = new IntersectionObserver(entries => {
    for (const {target, isIntersecting} of entries) {
      if (!isIntersecting) continue;
      observer.unobserve(target);
      target.parentElement.open = true;
    }
  }, {rootMargin: "0px 0px 200px"});
  for (const summary of document.querySelectorAll(".log-more > summary")) {
    observer.observe(summary);
  }
}
