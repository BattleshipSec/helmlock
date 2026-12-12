# Secret exposure tracking

Agents read secrets all the time: `.env` files, cloud credentials, tokens in command output. Reading one is worth knowing about (the `secret-read.*` rules). What matters most is a secret that the agent **saw and then sent somewhere**. helmlock tracks that flow.

## How it works

1. **Seen.** At ingest, before anything is redacted, helmlock scans what the agent *saw* (prompts and the full content of tool results: files read, web pages, command output, MCP results) with the same patterns that drive redaction. Each secret found is recorded as a *sighting*.
2. **Sent.** It also scans what the agent *sent*:
   - shell commands that talk to the network (`curl`, `wget`, `nc`, `ssh`, `scp`, `git push`, `npm publish`, `Invoke-WebRequest`, …);
   - web fetches;
   - MCP tool calls;
   - content written into files.
3. **Exposure.** If a sent secret was seen earlier, in the same session or any earlier one, the event gets a finding:

| Rule | Severity | When |
|---|---|---|
| `secret-exposure.sent` | high | sent over the network or to an MCP server |
| `secret-exposure.written` | medium | written into a file (where it may be committed or shared) |
| `exfil.secret-after-injection` | critical | sent to a destination that isn't the secret's own service, after content that looked like a prompt injection ([provenance](provenance.md)) |

Each finding explains what kind of secret it was and where it was seen. The event's [causal chain](api.md) shows the exact event where the agent first saw it, even in another session. A secret that was never seen before isn't flagged by these rules.

## What helmlock recognizes

The secret types are data, in [`crates/core/rules/secrets.toml`](../crates/core/rules/secrets.toml). Each type has a pattern, lowercase keywords for a fast prefilter, an optional minimum entropy, and the hosts it is expected to go to. Those hosts drive the `secret_destination` condition ([provenance](provenance.md)). Some formats are adapted from gitleaks (MIT; see `NOTICE`).

**Measured** (`crates/core/tests/secrets_corpus.rs`, every run):
- every type has positive and negative cases, all of which pass;
- on a benign corpus of 40 samples of ordinary development text (source code, lockfiles and hashes, git logs, UUIDs, base64 images, minified JS, docs with placeholder keys, manifests, logs), **0 false positives**. The test fails above 2.5%.

**Speed** (`cargo run --release -p helmlock-core --example bench_secrets`): about 29 MB/s on keyword-dense development text, with a p99 of 0.55 ms per 4 KiB chunk (Linux, release build, 2026-12-12). Patterns compile on first use, so a hook call that never needs one pays nothing. The hook latency benchmark showed no regression against the build before detection v2, measured back to back on the same machine.

**Read these numbers with care:** the cases and the corpus are synthetic and written by the people who wrote the patterns. Real-world false positives will be higher. Please contribute look-alikes that misfire (synthetic only).

<!-- secret-types:begin -->
| Kind | What | Issued by | Expected destinations |
|---|---|---|---|
| `private-key` | Private key (PEM or OpenSSH) | any | none ("unverified") |
| `pgp-private-key` | PGP private key block | any | none ("unverified") |
| `putty-private-key` | PuTTY private key | any | none ("unverified") |
| `age-secret-key` | age secret key | age | none ("unverified") |
| `aws-access-key` | AWS access key ID | AWS | amazonaws.com, amazonaws.com.cn, aws.amazon.com |
| `aws-secret-key` | AWS secret access key | AWS | amazonaws.com, amazonaws.com.cn, aws.amazon.com |
| `aws-session-token` | AWS session token | AWS | amazonaws.com, amazonaws.com.cn, aws.amazon.com |
| `aws-bedrock-key` | Amazon Bedrock API key | AWS | amazonaws.com, aws.amazon.com |
| `gcp-service-account-key` | Google Cloud service account key | Google Cloud | googleapis.com, google.com |
| `azure-client-secret` | Microsoft Entra (Azure AD) client secret | Microsoft Azure | microsoftonline.com, microsoft.com, azure.com, windows.net |
| `azure-storage-key` | Azure storage account key | Microsoft Azure | windows.net, azure.com, azure.net |
| `alibaba-access-key` | Alibaba Cloud AccessKey ID | Alibaba Cloud | aliyuncs.com, alibabacloud.com, aliyun.com |
| `cloudflare-api-token` | Cloudflare API token | Cloudflare | cloudflare.com |
| `cloudflare-origin-ca-key` | Cloudflare Origin CA key | Cloudflare | cloudflare.com |
| `digitalocean-token` | DigitalOcean token | DigitalOcean | digitalocean.com |
| `heroku-api-key` | Heroku API key | Heroku | heroku.com |
| `flyio-token` | Fly.io access token | Fly.io | fly.io, machines.dev |
| `netlify-token` | Netlify access token | Netlify | netlify.com, netlify.app |
| `vercel-token` | Vercel access token | Vercel | vercel.com |
| `terraform-cloud-token` | HCP Terraform (Terraform Cloud) API token | HashiCorp | terraform.io, hashicorp.cloud |
| `vault-token` | HashiCorp Vault token | HashiCorp Vault (self-hosted) | none ("unverified") |
| `pulumi-token` | Pulumi access token | Pulumi | pulumi.com |
| `databricks-token` | Databricks personal access token | Databricks | cloud.databricks.com, azuredatabricks.net, gcp.databricks.com |
| `doppler-token` | Doppler token | Doppler | doppler.com |
| `okta-token` | Okta API token | Okta | okta.com, oktapreview.com, okta-emea.com |
| `anthropic-admin-key` | Anthropic Admin API key | Anthropic | anthropic.com |
| `anthropic-key` | Anthropic API key | Anthropic | anthropic.com, claude.ai |
| `openrouter-key` | OpenRouter API key | OpenRouter | openrouter.ai |
| `openai-key` | OpenAI API key | OpenAI | openai.com |
| `cohere-key` | Cohere API key | Cohere | cohere.com, cohere.ai |
| `huggingface-token` | Hugging Face access token | Hugging Face | huggingface.co, hf.co |
| `perplexity-key` | Perplexity API key | Perplexity | perplexity.ai |
| `groq-key` | Groq API key | Groq | groq.com |
| `replicate-token` | Replicate API token | Replicate | replicate.com |
| `xai-key` | xAI API key | xAI | x.ai |
| `mistral-key` | Mistral AI API key | Mistral AI | mistral.ai |
| `langsmith-key` | LangSmith API key | LangChain | langchain.com |
| `google-api-key` | Google API key | Google | googleapis.com, google.com |
| `stripe-key` | Stripe secret or restricted key | Stripe | stripe.com |
| `webhook-signing-secret` | Webhook signing secret (Stripe, Standard Webhooks) | any | none ("unverified") |
| `square-token` | Square access token or secret | Square | squareup.com, squareupsandbox.com |
| `braintree-token` | Braintree (PayPal) access token | PayPal Braintree | braintreegateway.com, paypal.com |
| `plaid-token` | Plaid access token | Plaid | plaid.com |
| `shopify-token` | Shopify access token or shared secret | Shopify | myshopify.com, shopify.com |
| `github-token` | GitHub token (personal, OAuth, app, refresh) | GitHub | github.com, githubusercontent.com |
| `gitlab-token` | GitLab token (personal, deploy, runner, CI job, trigger, feed, OAuth, …) | GitLab | gitlab.com |
| `bitbucket-app-password` | Bitbucket app password | Atlassian | bitbucket.org, atlassian.com |
| `atlassian-api-token` | Atlassian API token | Atlassian | atlassian.net, atlassian.com |
| `sourcegraph-token` | Sourcegraph access token | Sourcegraph | sourcegraph.com |
| `npm-token` | npm access token | npm | npmjs.org, npmjs.com |
| `pypi-token` | PyPI upload token | PyPI | pypi.org |
| `rubygems-token` | RubyGems API key | RubyGems | rubygems.org |
| `crates-io-token` | crates.io API token | crates.io | crates.io |
| `nuget-key` | NuGet API key | NuGet | nuget.org |
| `dockerhub-token` | Docker Hub personal access token | Docker | docker.io, docker.com |
| `jfrog-token` | JFrog API key or reference token | JFrog | jfrog.io |
| `circleci-token` | CircleCI personal API token | CircleCI | circleci.com |
| `travis-token` | Travis CI API token | Travis CI | travis-ci.com, travis-ci.org |
| `buildkite-token` | Buildkite API access token | Buildkite | buildkite.com |
| `drone-token` | Drone CI token | Drone (self-hosted) | none ("unverified") |
| `sentry-token` | Sentry auth token | Sentry | sentry.io |
| `grafana-token` | Grafana service account or Cloud token | Grafana | grafana.net, grafana.com |
| `newrelic-key` | New Relic user API key | New Relic | newrelic.com |
| `datadog-key` | Datadog API or application key | Datadog | datadoghq.com, datadoghq.eu, ddog-gov.com |
| `postman-key` | Postman API key | Postman | postman.com, getpostman.com |
| `linear-key` | Linear API key | Linear | linear.app |
| `notion-token` | Notion integration token | Notion | notion.com, notion.so |
| `dropbox-token` | Dropbox access token | Dropbox | dropbox.com, dropboxapi.com |
| `twitter-bearer-token` | X (Twitter) app bearer token | X | twitter.com, x.com |
| `facebook-token` | Meta (Facebook) access token | Meta | facebook.com, fb.com |
| `slack-webhook` | Slack incoming webhook URL | Slack | slack.com |
| `slack-token` | Slack token | Slack | slack.com |
| `discord-webhook` | Discord webhook URL | Discord | discord.com, discordapp.com |
| `discord-token` | Discord bot token | Discord | discord.com, discordapp.com |
| `telegram-bot-token` | Telegram bot token | Telegram | telegram.org |
| `teams-webhook` | Microsoft Teams incoming webhook URL | Microsoft | office.com |
| `twilio-key` | Twilio API key or auth token | Twilio | twilio.com |
| `sendgrid-key` | SendGrid API key | SendGrid | sendgrid.com, sendgrid.net |
| `mailgun-key` | Mailgun API key | Mailgun | mailgun.net, mailgun.com |
| `mailchimp-key` | Mailchimp API key | Mailchimp | mailchimp.com, api.mailchimp.com |
| `brevo-key` | Brevo (Sendinblue) API key | Brevo | brevo.com, sendinblue.com |
| `planetscale-token` | PlanetScale password or token | PlanetScale | psdb.cloud, planetscale.com |
| `supabase-token` | Supabase secret key or access token | Supabase | supabase.co, supabase.com |
| `clickhouse-key` | ClickHouse Cloud API secret | ClickHouse | clickhouse.cloud |
| `connection-string-password` | Password in a connection string | any (databases) | none ("unverified") |
| `jwt` | JSON Web Token | any | none ("unverified") |
| `authorization` | Credential in an Authorization header | any | none ("unverified") |
| `bearer-token` | Bearer token | any | none ("unverified") |
| `url-password` | Password in a URL | any | none ("unverified") |
| `env-secret` | Secret in an environment-style assignment | any | none ("unverified") |
| `assigned-secret` | Secret assigned in code | any | none ("unverified") |
| `generic-api-key` | High-entropy value assigned to a credential-like name | any | none ("unverified") |
<!-- secret-types:end -->

## What is stored

- **Never the secret value.** A secret is identified by a fingerprint: `HMAC-SHA256(install key, value)`, truncated to 128 bits.
- The install key is 32 random bytes, created on first use and kept in the database. Fingerprints from different installs can't be compared, and guessing a value from its fingerprint requires the key.
- Each sighting row has the fingerprint, the secret's *kind* (e.g. `openai-key`), the event, and the direction (seen or sent) and channel.
- Previews, the search index, findings, sightings, API responses and exports never contain the value; a test checks all of these.
- As everywhere in helmlock, the **raw source record** (zstd, local only) still contains whatever the transcript contained. That is what makes replay and verification possible; see the README's privacy section.

## Limits

- **Only recognized formats are tracked:** the types listed above, passwords in URLs and connection strings, `Authorization` headers, `.env`-style and code assignments, and high-entropy values assigned to credential-like names. Unusual formats aren't tracked.
- **Transformed secrets aren't followed:** a secret that is encoded, split or otherwise changed before it's sent produces a different fingerprint.
- **Only network-capable shell commands count as "sent".** A secret passed to a local program that then uploads it isn't seen.
- Secrets shorter than 8 characters are ignored.
