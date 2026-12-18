# AsliHeat: check the heater before you plug it in

Every winter, fake room heaters, geysers and immersion rods with copied ISI marks show up in markets across India. They usually lack thermal and tip-over cut-offs, and they start house fires. A buyer has no way to tell a fake from a real one at the shop.

**Live:** https://1i46pm2r3h.execute-api.ap-south-1.amazonaws.com/ (AWS Lambda + API Gateway + DynamoDB, ap-south-1)

AsliHeat gives every genuine heater its own **cryptographically signed QR label** with a **hidden scratch-off code**. Anyone can scan the label to check it. Only the person who opens the box can register it. A copied label exposes itself on the next scan.

## How it works

| Who | Does what |
|---|---|
| Manufacturer | Creates a batch of labels on **Print labels**. Each label is a QR carrying the product details, signed with the manufacturer's Ed25519 key, plus a 6-character registration code printed under a scratch panel. |
| Buyer | Scans the QR with any phone camera. The page checks the signature on the phone (this works offline), then asks the server whether that label has been registered. After buying, they scratch the panel and register the heater to their phone. |
| Manufacturer / regulator | Watches **Fraud map**: forged labels, copied labels and customer reports, plotted where they were scanned. |

### Why copying a label doesn't work

The obvious attack is to photograph a genuine QR and print it on 1,000 fakes. Here's what happens:

- **The signature can't be faked.** Changing anything in the QR (wattage, licence number, unit ID) breaks the Ed25519 signature, and the scan shows *"This label wasn't issued by any manufacturer."*
- **The registration code isn't on the copy.** It's under the scratch panel, which the counterfeiter never sees on a sealed box. Without it, nobody can register the clone.
- **Once the real buyer registers, every copy gets flagged.** Any scan from another phone shows *"Someone else already registered this label."* If that scan is more than 100 km from where the owner registered, it's flagged as a likely copied label on the fraud map.
- **Spread before sale gets flagged too.** An unregistered label scanned on 5 or more different phones raises an alert.
- **Guessing the code is blocked.** The label locks after 5 wrong codes. Codes are stored only as SHA-256 hashes.
- **A leaked key shows up.** A label with a valid signature but no registry record is flagged, because that means the signing key leaked.

## Built on AWS

```
Phone ──HTTPS──▶ Amazon API Gateway (HTTP API) ──▶ AWS Lambda (Node.js 22, arm64) ──▶ Amazon DynamoDB
                     one function serves the web app and the JSON API          labels + scan events
```

- **AWS Lambda** signs labels (Ed25519 via `node:crypto`), verifies scans, runs the fraud rules and serves the single-page app, so there's only one thing to deploy.
- **Amazon API Gateway** HTTP API sits in front of Lambda.
- **Amazon DynamoDB** (on-demand) stores the labels and scan events. Registration is a **conditional write**, so two phones racing to register the same heater can't both win, and the PIN lockout is enforced in that same condition.
- **AWS SAM** (`template.yaml`) describes the whole stack. Local development uses **DynamoDB Local** in Docker.

Privacy: locations are rounded to about 1 km before they're stored. There are no accounts. A phone is identified only by a random ID in its own browser storage.

## Run it locally

Requires Node 22+ and Docker.

```bash
npm install
npm run keys        # writes .env with a signing key and prints your manufacturer key
npm run db          # starts DynamoDB Local on :8000
npm run dev         # http://localhost:3000
npm test            # end-to-end check of all trust rules
```

## Deploy to AWS

Requires the [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html) and AWS credentials.

```bash
source .env
sam build
sam deploy --guided --parameter-overrides SigningKey=$SIGNING_KEY AdminKey=$ADMIN_KEY
```

The `Url` output is the live app. Open it, go to **Print labels**, and use the `ADMIN_KEY` from `.env`.

## Next steps

- Copy-detection patterns: a microprinted noise patch that a phone-camera ML model (SageMaker) can tell apart from a reprint.
- Hindi and regional-language verdicts.
- Signing keys in AWS KMS or Secrets Manager instead of a Lambda environment variable.
- An SMS check for feature phones.
- Rollout to other counterfeit-prone electricals: extension boards, MCBs, chargers.
