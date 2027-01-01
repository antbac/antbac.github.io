# CWE-494
applicability: native
context: browser code that loads a library from a CDN

## Vulnerable
```javascript
export function loadCharts() {
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
>>>     script.src = "https://cdn.example.net/charts@latest/charts.min.js";
    script.onload = resolve;
    script.onerror = () => reject(new Error("Could not load charts"));
    document.head.append(script);
  });
}
```

## Secure
```javascript
+++ const CHARTS_URL = "https://cdn.example.net/charts@4.4.1/charts.min.js";
+++ const CHARTS_HASH = "sha384-LCIaGALJzJl6Sig++QFbI0w+3369EA6uxKbl652tvPjj2H16PyOCvSpUNHMFsKSu";

export function loadCharts() {
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
+++     script.src = CHARTS_URL;
+++     script.integrity = CHARTS_HASH;
+++     script.crossOrigin = "anonymous";
    script.onload = resolve;
    script.onerror = () => reject(new Error("Could not load charts"));
    document.head.append(script);
  });
}
```

## Why
A script from a CDN runs with the same rights as your own code: it can read the page, the form fields and everything the user can do. This page runs whatever the CDN returns today. If the CDN, the library's publisher account or the domain falls into the wrong hands, every visitor gets the new code at once, and nothing in your own repository has changed.

## Fix
The address names one exact version, and `integrity` holds the hash of the file you reviewed. The browser compares them before running anything; if they differ, the script is blocked and `onerror` fires. Only this one file is checked: if the library loads more scripts itself, they aren't covered. For a file from another site this needs `crossorigin`, and the CDN must allow it with a CORS header. `@latest` can't be combined with a fixed hash, because the page would break at the next release. The simplest alternative is to serve the file from your own site.
