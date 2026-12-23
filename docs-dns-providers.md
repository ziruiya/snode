# DNS Providers

Used by `cert_config.cert_mode: "dns"` for ACME DNS-01.

```yaml
cert_config:
  cert_mode: "dns"
  dns_provider: "cloudflare"
  dns_env:
    CLOUDFLARE_DNS_API_TOKEN: <redacted>
```

| provider | aliases | env |
|---|---|---|
| cloudflare | cf | `CLOUDFLARE_DNS_API_TOKEN`, `CF_API_TOKEN`, `CLOUDFLARE_API_TOKEN` |
| alidns | aliyun | `ALICLOUD_ACCESS_KEY_ID` (aliases `ALI_ACCESS_KEY_ID`, `ALIYUN_ACCESS_KEY_ID`), `ALICLOUD_ACCESS_KEY_SECRET` (aliases `ALI_ACCESS_KEY_SECRET`, `ALIYUN_ACCESS_KEY_SECRET`) — both required |
| tencentcloud | tencent | `TENCENTCLOUD_SECRET_ID` (alias `TENCENT_SECRET_ID`), `TENCENTCLOUD_SECRET_KEY` (alias `TENCENT_SECRET_KEY`), `TENCENTCLOUD_REGION` — id+key both required |
| route53 | aws | AWS credential chain (env / IAM role / profile); `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION` (alias `AWS_DEFAULT_REGION`), `AWS_SESSION_TOKEN`, `AWS_HOSTED_ZONE_ID`, `AWS_PROFILE` — all optional, ambient chain used when unset |
| godaddy | | `GODADDY_API_TOKEN` (full `KEY:SECRET`), or `GODADDY_API_KEY` + `GODADDY_API_SECRET` |
| namecheap | | `NAMECHEAP_API_KEY`, `NAMECHEAP_API_USER` (alias `NAMECHEAP_USER`), `NAMECHEAP_CLIENT_IP`, `NAMECHEAP_API_ENDPOINT` (optional; https on namecheap.com only, or loopback http for tests) — key+user both required |
| namesilo | | `NAMESILO_API_TOKEN` |
| digitalocean | do | `DO_AUTH_TOKEN`, `DIGITALOCEAN_TOKEN`, `DIGITALOCEAN_API_TOKEN` |
| linode | | `LINODE_TOKEN`, `LINODE_API_TOKEN` |
| hetzner | | `HETZNER_API_TOKEN`, `HETZNER_DNS_API_TOKEN` |
| gandi | | `GANDI_BEARER_TOKEN`, `GANDI_API_TOKEN`, `GANDI_PERSONAL_ACCESS_TOKEN` |
| porkbun | | `PORKBUN_API_KEY`, `PORKBUN_API_SECRET_KEY` (alias `PORKBUN_SECRET_API_KEY`) — both required |
| netlify | | `NETLIFY_PERSONAL_ACCESS_TOKEN`, `NETLIFY_AUTH_TOKEN`, `NETLIFY_API_TOKEN` |
| azure | | `AZURE_SUBSCRIPTION_ID`, `AZURE_RESOURCE_GROUP_NAME` (alias `AZURE_RESOURCE_GROUP`) — both required; `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` optional (ambient Azure credential chain when omitted) |
| googleclouddns | gcp, gcloud | `GCE_PROJECT` (aliases `GOOGLE_PROJECT_ID`, `GCP_PROJECT`), `GCE_SERVICE_ACCOUNT_FILE` (alias `GOOGLE_APPLICATION_CREDENTIALS`) |
| huaweicloud | huawei | `HUAWEICLOUD_ACCESS_KEY_ID` (alias `HUAWEI_ACCESS_KEY_ID`), `HUAWEICLOUD_SECRET_ACCESS_KEY` (alias `HUAWEI_SECRET_ACCESS_KEY`), `HUAWEICLOUD_REGION_ID` (alias `HUAWEI_REGION`) — id+secret both required |
| bunny | | `BUNNY_ACCESS_KEY`, `BUNNY_API_KEY` |
| duckdns | | `DUCKDNS_TOKEN`, `DUCKDNS_API_TOKEN`, `DUCKDNS_OVERRIDE_DOMAIN` (optional) |
| ovh | | `OVH_APPLICATION_KEY`, `OVH_APPLICATION_SECRET`, `OVH_CONSUMER_KEY`, `OVH_ENDPOINT` (optional) — key+secret+consumer all required |
| vultr | | `VULTR_API_TOKEN`, `VULTR_API_KEY` |
| desec | | `DESEC_TOKEN`, `DESEC_API_TOKEN` |
