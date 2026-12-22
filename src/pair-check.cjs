'use strict';
function checkPair(html,css){
    validateStatic(html,css);
    if(!/<main\b[^>]*\saria-labelledby="page-title"[^>]*>/i.test(html)||
       !/<h1\b[^>]*\sid="page-title"[^>]*>Review required<\/h1>/i.test(html)||
       !/<meta\s+name="description"\s+content="[^"<>]{12,160}"\s*\/?>/i.test(html)||
       !html.includes('Production blocked')||!html.includes('Integra Lab'))
        throw Error('INCOMPLETE_REVIEW_PAGE');
}
function validateStatic(html,css){
  // These are intentionally limited static smoke checks, NOT a sanitizer or full accessibility test.
  if(/<\s*(?:script|iframe|object|embed|base|form)\b|\bon[a-z]+\s*=|\b(?:javascript|data|https?|file):|(?:src|href)\s*=\s*["']\s*\/\//i.test(html)||/@import\b|url\s*\(/i.test(css))throw Error('UNSUPPORTED_ACTIVE_OR_EXTERNAL_CONTENT');
  if(!/<!doctype\s+html\s*>/i.test(html)||!/<html\b/i.test(html)||!/<meta\b[^>]*name\s*=\s*["']viewport["']/i.test(html)||!/<link\b[^>]*href\s*=\s*["'](?:\.\/)?styles\.css["']/i.test(html)||!/<main\b/i.test(html)||!/<h1\b/i.test(html)||!/<\/html\s*>/i.test(html))throw Error('HTML_SMOKE_CHECK_FAILED');
  if(!/\{[^}]+\}/.test(css))throw Error('CSS_SMOKE_CHECK_FAILED');
}
module.exports={validateStatic,checkPair};
