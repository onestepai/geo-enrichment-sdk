# GeoTraits by 1step.ai — Python SDK

[![GitHub license](https://img.shields.io/github/license/onestepai/geo-enrichment-sdk)](LICENSE)

**Privacy-preserving address enrichment with a hosted API and offline Python SDK.**

GeoTraits by [1step.ai](https://1step.ai) adds area-level population, household and housing statistics to customer, order and store addresses. Use the Python SDK for CRM batch enrichment, location intelligence and business analysis. With a compatible runtime and authorized market packages, addresses can be redacted, matched and enriched entirely inside your enterprise network.

[Explore GeoTraits](https://geo-enrich.1step.ai/en.html) · [Market coverage](https://geo-enrich.1step.ai/en-markets.html) · [Business solutions](https://geo-enrich.1step.ai/en-solutions.html) · [API documentation](https://geo-enrich.1step.ai/en-docs.html)

## What businesses can do

| Business challenge | How GeoTraits helps |
| --- | --- |
| Customer growth | Compare customer penetration across similar areas and identify underserved neighborhoods. |
| Area marketing | Compare orders per 1,000 households and evaluate local campaign outcomes. [Area marketing](https://geo-enrich.1step.ai/en-solutions-area-marketing.html) |
| Retail site selection | Compare drive-time catchments and additional reach across candidate stores. [Retail site selection](https://geo-enrich.1step.ai/en-solutions-site-selection.html) |
| Sales and service networks | Identify gaps and overlaps in territories and service coverage. |
| CRM address enrichment | Add neighborhood data to CRM records in batches and flag coarse or unmatched addresses. [CRM address enrichment](https://geo-enrich.1step.ai/en-solutions-crm-address-enrichment.html) |
| Enterprise data governance | Process authorized address packages inside your own environment and keep original customer addresses local. |

Area profiles describe statistical areas. Match precision, data coverage and available dimensions vary by market. Area statistics cannot establish an individual's income, age or other personal characteristics. Business decisions should also use the company's observed outcomes and operational data.

## Choose your integration

| Integration | Where queries run | What you need |
| --- | --- | --- |
| Hosted API | GeoTraits platform | An account, API credentials and online authorization for the market |
| Python SDK | Your application process | This SDK, the companion runtime for local queries, and an authorized address package |
| Self-hosted service | Your private network | The separately delivered runtime, address packages and supporting services |

This repository contains the Python SDK. It can call the hosted privacy API or download, verify and activate licensed address packages. Once a supported package and runtime are installed, local queries read a signed SQLite-backed reference index without network access. Local SDK queries require no separate Knowledge Space server, Azure Search, Azure Maps or Google Maps API key.

**The hosted API covers 51 markets. SDK v0.1.5 supports offline lookup in 47 of those markets.** In 24 markets it uses local address indexes, including full addresses processed privately when matching requires a civic number. The other 23 use statistical grids and accept your own WGS84 coordinates or an enterprise geocoder that runs within your network. Each offline market requires an authorized package and a compatible companion runtime. See [market coverage](https://geo-enrich.1step.ai/en-markets.html) and request runtime and licensed package access through the [SDK access application](https://geo-enrich.1step.ai/console/billing?product=packages&access=sdk).

## Installation

Python 3.12 or later is required. Install the published version from GitHub.

```sh
python -m pip install 'git+https://github.com/onestepai/geo-enrichment-sdk.git@v0.1.5'
python -m pip show geo-kyc-sdk
```

Or download `geo_kyc_sdk-0.1.5-py3-none-any.whl` from [releases](https://github.com/onestepai/geo-enrichment-sdk/releases) and install the local file.

```sh
python -m pip install ./geo_kyc_sdk-0.1.5-py3-none-any.whl
```

The distribution name `geo-kyc-sdk`, Python module `geo_kyc_sdk` and CLI command `geo-kyc-sdk` remain stable for compatibility with existing integrations.

## Quickstart — hosted address enrichment

Create an account and obtain API credentials from the [GeoTraits console](https://geo-enrich.1step.ai/console). Enable the market you want to query. Use the service endpoint below and provide the access key and secret access key through your application's secret manager or environment variables.

```sh
export GEO_KYC_SERVER="https://geo-enrich.1step.ai/geo-kyc-bff"
# Set GEO_KYC_ACCESS_KEY_ID and GEO_KYC_SECRET_ACCESS_KEY securely.
```

The following example submits minimized address fields for a public UK address.

```python
import os

from geo_kyc_sdk import Client, Credentials

with Client(os.environ["GEO_KYC_SERVER"], Credentials.from_env()) as client:
    profile = client.online_profile(
        road="Downing Street",
        postcode="SW1A 2AA",
        city="London",
        country="GB",
    )
    print(profile)
```

The SDK signs requests using the existing `X-GK-*` authentication headers. Hosted requests are subject to your account's market authorization and online usage allowance.

## Quickstart — offline address enrichment

### 1. Request access

Apply for the [Python SDK and address packages](https://geo-enrich.1step.ai/console/billing?product=packages&access=sdk). Obtain the authorized package details, the delivery service URL, and the trusted Ed25519 publisher verification key.

For in-process queries, install the approved companion runtime from the provided installation package. The runtime build must include adapters for the markets you use. Some markets also need libpostal and its models for full-address parsing. The runtime and licensed address data are delivered separately. The command below shows how to install a supplied runtime wheel.

```sh
python -m pip install /path/to/onestep_geo_kyc-0.2.2-py3-none-any.whl
```

### 2. Download and activate the address package

Use the same platform AK/SK. Set `GEO_KYC_DELIVERY_SERVER` to the approved delivery endpoint and `GEO_KYC_PACKAGE_ID` to the exact package identifier from your authorized package list.

```sh
umask 077
geo-kyc-sdk prepare --recipient ./recipient.key
geo-kyc-sdk packages \
  --server "$GEO_KYC_SERVER" \
  --delivery-server "$GEO_KYC_DELIVERY_SERVER" --country GB
```

Keep the recipient private key on your own maintenance system. Authorized self-service releases activate using the same platform AK/SK. Existing contracts that specify a recipient fingerprint continue to require the corresponding key.

```sh
geo-kyc-sdk --store ./geo-enrichment-data install "$GEO_KYC_PACKAGE_ID" \
  --server "$GEO_KYC_SERVER" \
  --delivery-server "$GEO_KYC_DELIVERY_SERVER" \
  --recipient ./recipient.key --signing-key ./publisher.pub

geo-kyc-sdk --store ./geo-enrichment-data status GB
```

The SDK retrieves authorized downloads directly from the delivery service, verifies the signed package and file hashes, activates index materials and switches the current local index only after successful validation.

### 3. Query locally

With the required files installed, disconnect from the public network and query the local index.

```python
from geo_kyc_sdk import RedactedAddress, Store

gb = Store("./geo-enrichment-data").open("GB")
address = RedactedAddress(
    road="Downing Street",
    postcode="SW1A 2AA",
    city="London",
    country="GB",
)
profile = gb.dimensions(address)
print(profile.status, profile.precision, len(profile.candidate_cells))
for dimension in profile.dimensions:
    print(dimension.name, dimension.description)
```

Use `gb.redact(full_address)`, `gb.resolve(address)` or `gb.dimensions(address)` to run the corresponding local operation. The CLI accepts JSON through standard input to avoid placing raw addresses in process arguments.

```sh
printf '%s\n' '{"road":"Downing Street","postcode":"SW1A 2AA","city":"London","country":"GB"}' |
  geo-kyc-sdk --store ./geo-enrichment-data dimensions GB
```

The UK example uses postcode-level matching. `coarse` indicates a broader geographic match. Other supported markets may return different match precision and profile dimensions.

### Local coordinates and enterprise geocoding

For coordinate-grid markets, read a profile using a coordinate that your organization already has. You can also pass an in-house geocoder callback that receives a validated `RedactedAddress` and returns `(latitude, longitude)` or `None`. The SDK resolves the coordinates against your signed local statistical grid without calling any external map API.

```python
de = Store("./geo-enrichment-data").open("DE")
profile = de.dimensions_at(48.1374, 11.5755)
address = RedactedAddress("Marienplatz", "80331", "München", "DE")
profile = de.dimensions(address, geocoder=my_enterprise_geocoder)
```

```sh
printf '%s\n' '{"latitude":48.1374,"longitude":11.5755}' | \
  geo-kyc-sdk --store ./geo-enrichment-data dimensions-at DE
```

Returned profiles contain statistical area information and candidate grid identifiers. They do not include the supplied coordinate or the source address.

### 4. Keep the reference data up to date

```sh
geo-kyc-sdk --store ./geo-enrichment-data update GB \
  --server "$GEO_KYC_SERVER" \
  --delivery-server "$GEO_KYC_DELIVERY_SERVER" \
  --recipient ./recipient.key --signing-key ./publisher.pub
```

Existing query instances continue reading the previous index version while new instances open the verified current version. For approved packages distributed into an air-gapped environment, the SDK also supports `install-local` and `apply-delta-local` with a matching signed package, publisher key and index key.

See the [complete SDK guide](https://geo-enrich.1step.ai/en/docs/sdk/) and [self-hosted service guide](https://geo-enrich.1step.ai/en/docs/self-hosted/) for details.

## Signed offline grid analysis

The SDK can open a separately approved, signed analysis package and query 1 km area profiles without network access. The optional `analysis` extra enables local WGS84 coordinate lookup.

```sh
python -m pip install 'geo-kyc-sdk[analysis] @ git+https://github.com/onestepai/geo-enrichment-sdk.git@v0.1.5'
```

Obtain the package and the trusted publisher public key through your approved delivery channel. The SDK checks the package signature, market, file hashes and expiry.

```python
from geo_kyc_sdk import AnalysisPackage, SigningKey

key = SigningKey.from_file("./analysis-publisher.pub")
analysis = AnalysisPackage.open("./hong-kong-analysis", key, market="HK")
cell = AnalysisPackage.cell_at(22.319, 114.168)
layers = analysis.profile(**cell)
sources = analysis.manifest["sources"]
```

The supported layers depend on the package. A Hong Kong pilot package can include WorldPop population estimates, Overture merchant category counts and GHSL building volume. Missing cells return `None`. Source versions and the expiration date are available in the manifest.

When area context is enabled for your hosted endpoint, market and API key, pass `analysis_cell=cell` to `Client.online_profile()`. The SDK calculates the grid cell locally and submits the cell with the usual minimized address fields. The `area_context` describes the supplied area, and the existing address fields report the address match and its precision.

## Upgrading an existing installation

Version 0.1.5 adds local address lookup for Iceland (IS) and Uruguay (UY), and coordinate-grid lookup for Ecuador (EC), Kenya (KE) and Serbia (RS). It also packages signed offline grid analysis in a tagged release. For the new markets, obtain the corresponding runtime build and activate the authorized address package.

The distribution name, imports, CLI arguments, configuration variables, signature format and local store format remain compatible. Existing AK/SK credentials and already activated packages can continue to be used with a compatible runtime. HTTPS gateway base paths such as `/geo-kyc-bff` and the existing signed API paths remain supported.

## Security and data handling

- Keep the secret access key and activation recipient private key outside source control. Use a secret manager or a permission-restricted credentials file.
- Downloads use temporary object URLs scoped to authorized packages. Package signatures and checksums are validated before activation.
- The SDK's local query path processes addresses in memory and reads local reference data. Local queries do not consume the platform's online query allowance.
- A local reference package contains licensed area statistics and supporting address-index data. Its permitted use and update terms follow the relevant package agreement.
- HTTPS certificate validation remains enabled for the platform and download endpoints.

## Development and tests

```sh
python -m pip install -e '.[test]'
python -m pytest -q
```

The public test suite uses generated test credentials and synthetic signed packages. Offline integration tests require the separately provided compatible runtime and are skipped when it is not installed. With the runtime available, the suite verifies signed requests, independent delivery endpoints, package activation, offline lookups, downloads and updates.

## License

The SDK source in this repository is licensed under the [Apache License 2.0](LICENSE). The separately delivered companion runtime, hosted service and reference data are subject to their own terms.

## Contact

For commercial enquiries, market coverage, reference data or enterprise deployment support, contact [info@1step.ai](mailto:info@1step.ai).

Copyright © 2026 1step.ai.
