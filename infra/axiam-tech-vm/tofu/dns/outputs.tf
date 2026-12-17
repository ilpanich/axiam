output "records" {
  description = "What this stage published, for a `dig` comparison (runbook §6)."
  value = concat(
    [for k, r in cloudflare_dns_record.a : "${r.name}  A  ${r.content}  (proxied=${r.proxied})"],
    [for r in cloudflare_dns_record.caa_issue : "${r.name}  CAA  0 issue \"${r.data.value}\""],
    [for r in cloudflare_dns_record.caa_iodef : "${r.name}  CAA  0 iodef \"${r.data.value}\""],
  )
}
