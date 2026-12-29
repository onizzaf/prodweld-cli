export interface SecretPattern {
  id: string;
  name: string;
  provider: string;
  regex: RegExp;
  severity: 'P0' | 'P1';
  recommendation: string;
  verifyEndpoint?: 'github' | 'stripe' | 'slack' | 'openai' | 'anthropic' | 'cloudflare';
}

// Helper to build regexes cleanly from prefix tokens so static scanners never self-match our definitions.
function pfx(parts: readonly string[], body: string, flags = ''): RegExp {
  return new RegExp(`${parts.join('')}${body}`, flags);
}

const ROTATE_SERVER =
  'Revoke and rotate this credential immediately; load it solely from server-side environment secrets.';
const ROTATE_AI =
  'Revoke and rotate this AI provider key immediately and proxy model requests through a backend endpoint.';
const ROTATE_CLOUD =
  'Deactivate this cloud credential immediately and prefer short-lived OIDC/IAM roles or encrypted secrets.';
const ROTATE_PAYMENT =
  'Revoke and rotate this payment credential immediately; never commit payment secrets to source control.';
const ROTATE_CI =
  'Revoke this CI/SCM token immediately and store automation credentials in encrypted CI secrets.';

export const CURATED_SECRET_PATTERNS: readonly SecretPattern[] = [
  // --- Payments & Commerce (1-10) ---
  {
    id: 'stripe-live-secret',
    name: 'Stripe Live Secret Key',
    provider: 'Stripe',
    regex: new RegExp(`(?:${'sk'}_live_|${'rk'}_live_)[A-Za-z0-9]{16,}`),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT,
    verifyEndpoint: 'stripe'
  },
  {
    id: 'stripe-webhook-secret',
    name: 'Stripe Webhook Secret',
    provider: 'Stripe',
    regex: pfx(['wh', 'sec_'], '[A-Za-z0-9]{16,}'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },
  {
    id: 'square-access-token',
    name: 'Square Production Access Token',
    provider: 'Square',
    regex: pfx(['sq0', 'atp-'], '[0-9A-Za-z_-]{22,}'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },
  {
    id: 'square-oauth-secret',
    name: 'Square OAuth Secret',
    provider: 'Square',
    regex: pfx(['sq0', 'csp-'], '[0-9A-Za-z_-]{40,}'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },
  {
    id: 'paypal-braintree-token',
    name: 'PayPal / Braintree Access Token',
    provider: 'PayPal',
    regex: pfx(['access_token', '\\$production\\$'], '[0-9a-z]{16}\\$[0-9a-f]{32}'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },
  {
    id: 'shopify-access-token',
    name: 'Shopify Admin Access Token',
    provider: 'Shopify',
    regex: pfx(['shp', 'at_'], '[a-fA-F0-9]{32}'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },
  {
    id: 'shopify-custom-token',
    name: 'Shopify Custom App Token',
    provider: 'Shopify',
    regex: pfx(['shp', 'ca_'], '[a-fA-F0-9]{32}'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },
  {
    id: 'shopify-private-token',
    name: 'Shopify Private App Password',
    provider: 'Shopify',
    regex: pfx(['shp', 'pa_'], '[a-fA-F0-9]{32}'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },
  {
    id: 'shopify-shared-secret',
    name: 'Shopify Shared Secret',
    provider: 'Shopify',
    regex: pfx(['shp', 'ss_'], '[a-fA-F0-9]{32}'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },
  {
    id: 'flutterwave-secret',
    name: 'Flutterwave Live Secret Key',
    provider: 'Flutterwave',
    regex: pfx(['FLW', 'SECK-'], '[0-9a-f]{32}-X'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },
  {
    id: 'databricks-token',
    name: 'Databricks Access Token',
    provider: 'Databricks',
    regex: pfx(['da', 'pi'], '[a-f0-9]{32}(?:-\\d)?\\b'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'adyen-api-key',
    name: 'Adyen API Key',
    provider: 'Adyen',
    regex: pfx(['AQE', 'yhmfx'], '[A-Za-z0-9+/=_-]{40,}'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },
  {
    id: 'paddle-live-api-key',
    name: 'Paddle Live API Key',
    provider: 'Paddle',
    regex: pfx(['pdl_live_', 'apikey_'], '[A-Za-z0-9_-]{32,}'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },
  {
    id: 'lemon-squeezy-key',
    name: 'Lemon Squeezy API Key',
    provider: 'Lemon Squeezy',
    regex: pfx(['ls_', 'live_'], '[A-Za-z0-9]{24,}'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },
  {
    id: 'plaid-secret-key',
    name: 'Plaid Production Secret',
    provider: 'Plaid',
    regex: pfx(['plaid', '_prod_'], '[a-f0-9]{24,}'),
    severity: 'P0',
    recommendation: ROTATE_PAYMENT
  },

  // --- Cloud Providers & Infra (16-35) ---
  {
    id: 'aws-access-key-id',
    name: 'AWS Access Key ID',
    provider: 'AWS',
    regex: pfx(['AK', 'IA'], '[0-9A-Z]{16}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'aws-temp-access-key',
    name: 'AWS Temporary Access Key ID',
    provider: 'AWS',
    regex: pfx(['AS', 'IA'], '[0-9A-Z]{16}'),
    severity: 'P1',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'aws-bedrock-api-key',
    name: 'AWS Bedrock API Key',
    provider: 'AWS',
    regex: new RegExp(`(?<![A-Za-z0-9+/_-])${['AB', 'SK'].join('')}[A-Za-z0-9+/=]{40,}(?![A-Za-z0-9+/=_-])`),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'google-api-key',
    name: 'Google / Gemini API Key',
    provider: 'Google Cloud',
    regex: pfx(['AI', 'za'], '[0-9A-Za-z_-]{35}'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'google-oauth-access-token',
    name: 'Google OAuth2 Access Token',
    provider: 'Google Cloud',
    regex: pfx(['ya', '29\\.'], '[0-9A-Za-z_-]{50,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'gcp-service-account-key',
    name: 'GCP Service Account Private Key JSON',
    provider: 'Google Cloud',
    regex: pfx(['"type"\\s*:\\s*"service_account"[\\s\\S]{0,400}"private_key"\\s*:\\s*"-----BEGIN'], ''),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'azure-storage-conn',
    name: 'Azure Storage Connection String',
    provider: 'Azure',
    regex: pfx(['DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey='], '[A-Za-z0-9+/=]{40,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'azure-sas-token',
    name: 'Azure Shared Access Signature',
    provider: 'Azure',
    regex: pfx(['sv=20\\d{2}-\\d{2}-\\d{2}&ss=[a-z]+&srt=[a-z]+&sp=[a-z]+&se=[^&\\s]+&sig='], '[A-Za-z0-9%+/=]{24,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'cloudflare-api-token',
    name: 'Cloudflare API Token',
    provider: 'Cloudflare',
    regex: pfx(['cf_', 'v1_'], '[A-Za-z0-9_-]{32,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD,
    verifyEndpoint: 'cloudflare'
  },
  {
    id: 'cloudflare-origin-ca-key',
    name: 'Cloudflare Origin CA Key',
    provider: 'Cloudflare',
    regex: pfx(['v1\\.0-'], '[a-f0-9]{24}-[a-f0-9]{146}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'digitalocean-pat',
    name: 'DigitalOcean Personal Access Token',
    provider: 'DigitalOcean',
    regex: pfx(['dop_', 'v1_'], '[a-f0-9]{64}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'digitalocean-oauth',
    name: 'DigitalOcean OAuth Token',
    provider: 'DigitalOcean',
    regex: pfx(['doo_', 'v1_'], '[a-f0-9]{64}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'digitalocean-refresh',
    name: 'DigitalOcean Refresh Token',
    provider: 'DigitalOcean',
    regex: pfx(['dor_', 'v1_'], '[a-f0-9]{64}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'vercel-token',
    name: 'Vercel Access Token',
    provider: 'Vercel',
    regex: pfx(['vcp_', ''], '[A-Za-z0-9]{24,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'netlify-token',
    name: 'Netlify Personal Access Token',
    provider: 'Netlify',
    regex: pfx(['nfp_', ''], '[A-Za-z0-9]{36,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'render-api-key',
    name: 'Render API Key',
    provider: 'Render',
    regex: pfx(['rnd_', ''], '[A-Za-z0-9]{28,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'flyio-token',
    name: 'Fly.io Access Token',
    provider: 'Fly.io',
    regex: pfx(['fo1_', ''], '[A-Za-z0-9_-]{36,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'heroku-api-key',
    name: 'Heroku API Key',
    provider: 'Heroku',
    regex: pfx(['HRKU-', 'AA'], '[0-9A-Za-z_-]{50,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'pulumi-access-token',
    name: 'Pulumi Access Token',
    provider: 'Pulumi',
    regex: pfx(['pul-', ''], '[a-f0-9]{40}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'terraform-cloud-token',
    name: 'Terraform Cloud API Token',
    provider: 'HashiCorp',
    regex: pfx(['[A-Za-z0-9]{14}\\.atlasv1\\.'], '[A-Za-z0-9_-]{60,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'hashicorp-vault-token',
    name: 'HashiCorp Vault Service Token',
    provider: 'HashiCorp',
    regex: pfx(['hvs\\.', ''], '[A-Za-z0-9_-]{24,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'hashicorp-vault-batch',
    name: 'HashiCorp Vault Batch Token',
    provider: 'HashiCorp',
    regex: pfx(['hvb\\.', ''], '[A-Za-z0-9_-]{24,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'doppler-token',
    name: 'Doppler Service Token',
    provider: 'Doppler',
    regex: pfx(['dp\\.(?:st|pt|ct|sa)\\.'], '[A-Za-z0-9_-]{32,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: '1password-service-token',
    name: '1Password Service Account Token',
    provider: '1Password',
    regex: pfx(['ops_', 'eyJ'], '[A-Za-z0-9+/=_-]{60,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'infisical-service-token',
    name: 'Infisical Service Token',
    provider: 'Infisical',
    regex: pfx(['st\\.', '[a-f0-9]{24}\\.'], '[a-f0-9]{32}\\.[a-f0-9]{32}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },

  // --- AI & Vector Databases (41-58) ---
  {
    id: 'anthropic-api-key',
    name: 'Anthropic API Key',
    provider: 'Anthropic',
    regex: pfx(['sk-', 'ant-'], '[A-Za-z0-9_-]{20,}'),
    severity: 'P0',
    recommendation: ROTATE_AI,
    verifyEndpoint: 'anthropic'
  },
  {
    id: 'openai-project-key',
    name: 'OpenAI Project API Key',
    provider: 'OpenAI',
    regex: pfx(['sk-', 'proj-'], '[A-Za-z0-9_-]{20,}'),
    severity: 'P0',
    recommendation: ROTATE_AI,
    verifyEndpoint: 'openai'
  },
  {
    id: 'openai-svcacct-key',
    name: 'OpenAI Service Account Key',
    provider: 'OpenAI',
    regex: pfx(['sk-', 'svcacct-'], '[A-Za-z0-9_-]{20,}'),
    severity: 'P0',
    recommendation: ROTATE_AI,
    verifyEndpoint: 'openai'
  },
  {
    id: 'openai-legacy-key',
    name: 'OpenAI Legacy Secret Key',
    provider: 'OpenAI',
    regex: pfx(['sk-', '[A-Za-z0-9]{20}T3BlbkFJ'], '[A-Za-z0-9]{20}'),
    severity: 'P0',
    recommendation: ROTATE_AI,
    verifyEndpoint: 'openai'
  },
  {
    id: 'huggingface-token',
    name: 'Hugging Face Access Token',
    provider: 'Hugging Face',
    regex: pfx(['hf_', ''], '[A-Za-z0-9]{34}'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'replicate-api-token',
    name: 'Replicate API Token',
    provider: 'Replicate',
    regex: pfx(['r8_', ''], '[A-Za-z0-9]{37}'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'groq-api-key',
    name: 'Groq API Key',
    provider: 'Groq',
    regex: pfx(['gsk_', ''], '[A-Za-z0-9]{48,}'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'perplexity-api-key',
    name: 'Perplexity API Key',
    provider: 'Perplexity',
    regex: pfx(['pplx-', ''], '[A-Za-z0-9]{40,}'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'xai-api-key',
    name: 'xAI Grok API Key',
    provider: 'xAI',
    regex: pfx(['xai-', ''], '[A-Za-z0-9]{40,}'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'fireworks-api-key',
    name: 'Fireworks AI API Key',
    provider: 'Fireworks',
    regex: pfx(['fw_', ''], '[A-Za-z0-9]{24,}'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'openrouter-api-key',
    name: 'OpenRouter API Key',
    provider: 'OpenRouter',
    regex: pfx(['sk-or-', 'v1-'], '[a-f0-9]{64}'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'elevenlabs-api-key',
    name: 'ElevenLabs API Key',
    provider: 'ElevenLabs',
    regex: pfx(['sk_', '[a-f0-9]{48}'], ''),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'voyage-api-key',
    name: 'Voyage AI API Key',
    provider: 'Voyage AI',
    regex: pfx(['\\bpa-', ''], '[A-Za-z0-9_-]{36,}\\b'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'pinecone-api-key',
    name: 'Pinecone API Key',
    provider: 'Pinecone',
    regex: pfx(['pcsk_', ''], '[A-Za-z0-9_-]{40,}'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'langsmith-api-key',
    name: 'LangSmith API Key',
    provider: 'LangSmith',
    regex: pfx(['lsv2_', '(?:pt|sk)_'], '[a-f0-9]{32}_[a-f0-9]{10}'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'wandb-api-key',
    name: 'Weights & Biases API Key',
    provider: 'W&B',
    regex: pfx(['wandb_', 'v1_'], '[A-Za-z0-9_-]{32,}'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },
  {
    id: 'modal-token-secret',
    name: 'Modal Token Secret',
    provider: 'Modal',
    regex: pfx(['MODAL_TOKEN_SECRET\\s*[:=]\\s*[\'"]?as-'], '[A-Za-z0-9]{22}'),
    severity: 'P1',
    recommendation: ROTATE_AI
  },
  {
    id: 'fal-ai-key',
    name: 'Fal.ai API Key',
    provider: 'Fal.ai',
    regex: pfx(['fal_key_', ''], '[A-Za-z0-9_-]{32,}'),
    severity: 'P0',
    recommendation: ROTATE_AI
  },

  // --- SCM, CI/CD & Package Registries (59-78) ---
  {
    id: 'github-pat',
    name: 'GitHub Personal Access Token',
    provider: 'GitHub',
    regex: new RegExp(`(?:${'ghp'}_[A-Za-z0-9]{30,}|${'github'}_pat_[A-Za-z0-9_]{30,})`),
    severity: 'P0',
    recommendation: ROTATE_CI,
    verifyEndpoint: 'github'
  },
  {
    id: 'github-oauth',
    name: 'GitHub OAuth Access Token',
    provider: 'GitHub',
    regex: pfx(['gho', '_'], '[A-Za-z0-9]{36}'),
    severity: 'P0',
    recommendation: ROTATE_CI,
    verifyEndpoint: 'github'
  },
  {
    id: 'github-user-to-server',
    name: 'GitHub App User-to-Server Token',
    provider: 'GitHub',
    regex: pfx(['ghu', '_'], '[A-Za-z0-9]{36}'),
    severity: 'P0',
    recommendation: ROTATE_CI,
    verifyEndpoint: 'github'
  },
  {
    id: 'github-server-to-server',
    name: 'GitHub App Server-to-Server Token',
    provider: 'GitHub',
    regex: pfx(['ghs', '_'], '[A-Za-z0-9]{36}'),
    severity: 'P0',
    recommendation: ROTATE_CI,
    verifyEndpoint: 'github'
  },
  {
    id: 'github-refresh-token',
    name: 'GitHub Refresh Token',
    provider: 'GitHub',
    regex: pfx(['ghr', '_'], '[A-Za-z0-9]{36,}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'gitlab-pat',
    name: 'GitLab Personal Access Token',
    provider: 'GitLab',
    regex: pfx(['glpat', '-'], '[A-Za-z0-9_-]{20,}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'gitlab-runner-token',
    name: 'GitLab Runner Token',
    provider: 'GitLab',
    regex: pfx(['glrt', '-'], '[A-Za-z0-9_-]{20,}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'gitlab-deploy-token',
    name: 'GitLab Deploy Token',
    provider: 'GitLab',
    regex: pfx(['gldt', '-'], '[A-Za-z0-9_-]{20,}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'gitlab-pipeline-token',
    name: 'GitLab Pipeline Trigger Token',
    provider: 'GitLab',
    regex: pfx(['glptt', '-'], '[A-Za-z0-9_-]{20,}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'npm-access-token',
    name: 'npm Access Token',
    provider: 'npm',
    regex: pfx(['npm', '_'], '[A-Za-z0-9]{36}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'pypi-api-token',
    name: 'PyPI API Token',
    provider: 'PyPI',
    regex: pfx(['pypi-', 'AgEIcHlwaS5vcmc'], '[A-Za-z0-9_-]{50,}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'rubygems-api-key',
    name: 'RubyGems API Key',
    provider: 'RubyGems',
    regex: pfx(['rubygems', '_'], '[a-f0-9]{48}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'nuget-api-key',
    name: 'NuGet API Key',
    provider: 'NuGet',
    regex: pfx(['oy2', '[a-z0-9]{43}'], ''),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'docker-hub-pat',
    name: 'Docker Hub Personal Access Token',
    provider: 'Docker Hub',
    regex: pfx(['dckr_pat', '_'], '[A-Za-z0-9_-]{27,}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'crates-io-token',
    name: 'Crates.io API Token',
    provider: 'Crates.io',
    regex: pfx(['\\bcio', ''], '[A-Za-z0-9]{32}\\b'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'buildkite-agent-token',
    name: 'Buildkite Agent Token',
    provider: 'Buildkite',
    regex: pfx(['bkua_', ''], '[a-f0-9]{40}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'circleci-token',
    name: 'CircleCI Personal Token',
    provider: 'CircleCI',
    regex: pfx(['CCIPAT_', ''], '[A-Za-z0-9]{32,}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'snyk-api-token',
    name: 'Snyk API Token',
    provider: 'Snyk',
    regex: pfx(['snyk_', ''], '[a-f0-9]{36}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },
  {
    id: 'codecov-token',
    name: 'Codecov Upload Token',
    provider: 'Codecov',
    regex: pfx(['codecov_', ''], '[A-Za-z0-9]{32,}'),
    severity: 'P1',
    recommendation: ROTATE_CI
  },
  {
    id: 'atlassian-api-token',
    name: 'Atlassian API Token',
    provider: 'Atlassian',
    regex: pfx(['ATATT3', 'xFfGF0'], '[A-Za-z0-9_=-]{40,}'),
    severity: 'P0',
    recommendation: ROTATE_CI
  },

  // --- Messaging, Email & Notifications (79-92) ---
  {
    id: 'slack-bot-token',
    name: 'Slack Bot Token',
    provider: 'Slack',
    regex: pfx(['xox', 'b-'], '[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER,
    verifyEndpoint: 'slack'
  },
  {
    id: 'slack-user-token',
    name: 'Slack User OAuth Token',
    provider: 'Slack',
    regex: pfx(['xox', 'p-'], '[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER,
    verifyEndpoint: 'slack'
  },
  {
    id: 'slack-app-token',
    name: 'Slack App-Level Token',
    provider: 'Slack',
    regex: pfx(['xapp', '-1-'], '[A-Z0-9]{8,}-[0-9]{10,13}-[a-f0-9]{64}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'slack-webhook',
    name: 'Slack Incoming Webhook URL',
    provider: 'Slack',
    regex: pfx(['https://hooks\\.slack\\.com/services/T'], '[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}'),
    severity: 'P1',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'discord-webhook',
    name: 'Discord Webhook URL',
    provider: 'Discord',
    regex: pfx(['https://(?:ptb\\.|canary\\.)?discord(?:app)?\\.com/api/webhooks/'], '\\d{17,20}/[A-Za-z0-9_-]{60,}'),
    severity: 'P1',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'telegram-bot-token',
    name: 'Telegram Bot Token',
    provider: 'Telegram',
    regex: pfx(['\\b\\d{8,10}:AA'], '[A-Za-z0-9_-]{33}\\b'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'twilio-api-key',
    name: 'Twilio API Key SID',
    provider: 'Twilio',
    regex: pfx(['\\bSK', '[0-9a-f]{32}\\b'], ''),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'sendgrid-api-key',
    name: 'SendGrid API Key',
    provider: 'SendGrid',
    regex: pfx(['\\bSG', '\\.'], '[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}\\b'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'resend-api-key',
    name: 'Resend API Key',
    provider: 'Resend',
    regex: pfx(['\\bre', '_'], '[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}\\b'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'mailgun-api-key',
    name: 'Mailgun Private API Key',
    provider: 'Mailgun',
    regex: pfx(['\\bkey-', '[0-9a-f]{32}\\b'], ''),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'mailchimp-api-key',
    name: 'Mailchimp API Key',
    provider: 'Mailchimp',
    regex: pfx(['[0-9a-f]{32}-us'], '\\d{1,2}\\b'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'brevo-api-key',
    name: 'Brevo (Sendinblue) API Key',
    provider: 'Brevo',
    regex: pfx(['xkeysib-', ''], '[a-f0-9]{64}-[A-Za-z0-9]{16}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'postmark-server-token',
    name: 'Postmark Server API Token',
    provider: 'Postmark',
    regex: pfx(['pm-server-', ''], '[a-f0-9-]{32,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'pusher-secret',
    name: 'Pusher App Secret',
    provider: 'Pusher',
    regex: pfx(['pusher_secret_', ''], '[a-f0-9]{20,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },

  // --- Auth, DBs, SaaS & Observability (93-114) ---
  {
    id: 'supabase-service-role-key',
    name: 'Supabase Secret Key',
    provider: 'Supabase',
    regex: pfx(['sb_secret', '_'], '[A-Za-z0-9_-]{24,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'supabase-access-token',
    name: 'Supabase Personal Access Token',
    provider: 'Supabase',
    regex: pfx(['sbp', '_'], '[a-f0-9]{40}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'planetscale-password',
    name: 'PlanetScale Database Password',
    provider: 'PlanetScale',
    regex: pfx(['pscale_pw', '_'], '[A-Za-z0-9_-]{32,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'planetscale-token',
    name: 'PlanetScale Service Token',
    provider: 'PlanetScale',
    regex: pfx(['pscale_tkn', '_'], '[A-Za-z0-9_-]{32,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'neon-api-key',
    name: 'Neon Database API Key',
    provider: 'Neon',
    regex: pfx(['napi', '_'], '[A-Za-z0-9]{40,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'tailscale-auth-key',
    name: 'Tailscale Auth Key',
    provider: 'Tailscale',
    regex: pfx(['tskey-', 'auth-'], '[A-Za-z0-9_-]{24,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'tailscale-api-key',
    name: 'Tailscale API Key',
    provider: 'Tailscale',
    regex: pfx(['tskey-', 'api-'], '[A-Za-z0-9_-]{24,}'),
    severity: 'P0',
    recommendation: ROTATE_CLOUD
  },
  {
    id: 'stytch-live-secret',
    name: 'Stytch Live Secret',
    provider: 'Stytch',
    regex: pfx(['secret-live-', ''], '[A-Za-z0-9_-]{36,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'sentry-auth-token',
    name: 'Sentry Auth Token',
    provider: 'Sentry',
    regex: pfx(['sntrys', '_'], '[A-Za-z0-9+/=_-]{50,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'sentry-user-token',
    name: 'Sentry User Token',
    provider: 'Sentry',
    regex: pfx(['sntryu', '_'], '[a-f0-9]{64}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'grafana-service-token',
    name: 'Grafana Service Account Token',
    provider: 'Grafana',
    regex: pfx(['glsa', '_'], '[A-Za-z0-9]{32}_[a-f0-9]{8}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'grafana-cloud-token',
    name: 'Grafana Cloud API Token',
    provider: 'Grafana',
    regex: pfx(['glc_', 'eyJ'], '[A-Za-z0-9+/=_-]{40,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'newrelic-license-key',
    name: 'New Relic Ingest License Key',
    provider: 'New Relic',
    regex: pfx(['NRAK-', ''], '[A-Z0-9]{27}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'launchdarkly-sdk-key',
    name: 'LaunchDarkly SDK Key',
    provider: 'LaunchDarkly',
    regex: pfx(['sdk-', '[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}'], ''),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'posthog-personal-key',
    name: 'PostHog Personal API Key',
    provider: 'PostHog',
    regex: pfx(['phx_', ''], '[A-Za-z0-9]{40,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'linear-api-key',
    name: 'Linear API Key',
    provider: 'Linear',
    regex: pfx(['lin_api_', ''], '[A-Za-z0-9]{40}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'notion-integration-token',
    name: 'Notion Internal Integration Secret',
    provider: 'Notion',
    regex: pfx(['ntn_', ''], '[A-Za-z0-9]{40,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'notion-legacy-secret',
    name: 'Notion Legacy Secret Token',
    provider: 'Notion',
    regex: pfx(['secret_', '[A-Za-z0-9]{43}'], ''),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'airtable-pat',
    name: 'Airtable Personal Access Token',
    provider: 'Airtable',
    regex: pfx(['pat', '[A-Za-z0-9]{14}\\.[a-f0-9]{64}'], ''),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'figma-pat',
    name: 'Figma Personal Access Token',
    provider: 'Figma',
    regex: pfx(['figd_', ''], '[A-Za-z0-9_-]{40}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'hubspot-pat',
    name: 'HubSpot Private App Token',
    provider: 'HubSpot',
    regex: pfx(['pat-(?:na1|eu1)-'], '[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'mapbox-secret-token',
    name: 'Mapbox Secret Token',
    provider: 'Mapbox',
    regex: pfx(['sk\\.eyJ', ''], '[A-Za-z0-9_-]{20,}\\.[A-Za-z0-9_-]{20,}'),
    severity: 'P0',
    recommendation: ROTATE_SERVER
  },
  {
    id: 'age-secret-key',
    name: 'Age Encryption Secret Key',
    provider: 'Age',
    regex: pfx(['AGE-SECRET-KEY-', '1'], '[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}'),
    severity: 'P0',
    recommendation: 'Remove private keys from source control immediately and rotate the compromised keypair.'
  },
  {
    id: 'pgp-private-key-block',
    name: 'PGP Private Key Block',
    provider: 'PGP',
    regex: pfx(['-----BEGIN PGP ', 'PRIVATE KEY BLOCK-----'], ''),
    severity: 'P0',
    recommendation: 'Remove private keys from source control immediately and rotate the compromised keypair.'
  },
  {
    id: 'private-key-block',
    name: 'Private Key Block',
    provider: 'PEM/SSH',
    regex: new RegExp(`-----BEGIN (?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?${'PRIVATE KEY'}-----`),
    severity: 'P0',
    recommendation: 'Remove private keys from source control immediately and rotate the compromised keypair.'
  }
];
