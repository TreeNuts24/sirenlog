export const XSS_SAMPLES = [
  "<img src=x onerror=XSS_PROBE_EXAMPLE>",
  "<script>XSS_PROBE_EXAMPLE</script>",
  "[go](javascript:XSS_PROBE_EXAMPLE)",
  "[go](data:text/html,XSS_PROBE_EXAMPLE)",
  "[go](vbscript:XSS_PROBE_EXAMPLE)",
];
