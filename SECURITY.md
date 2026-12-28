# security and responsible reporting

the l1 wallet and the changes to the included node have not been independently audited. the ordinary wallet can produce live bitcoin transactions. use isolated regtest for evaluation. the optional signet workflow reads public blocks and can prepare signed test transactions. it never broadcasts automatically. the research rules run only on disconnected regtest. **use disposable keys and test value. never send real bitcoin to an experimental script.** see the [security boundaries](BOUNDARIES.md) and [research node](research/README.md).

## private reports

use the [private vulnerability report form](https://github.com/glyphteck/pq-shielded-btc/security/advisories/new). sign in to github and select **Security → Advisories → Report a vulnerability**. keep sensitive details out of public issues and pull requests.

include the affected revision and component, what you observed, and the potential impact. distinguish stock bitcoin validation, wallet checks, delivery and the experimental node. share only the minimum public regtest information needed to understand the report. keep keys, backup records, private payment data, credentials, personal information and machine logs out of submissions.

keep research on a local, disconnected setup that you control. this project grants no permission to test public networks, third-party services or other people's systems. please have a person review automated results before submitting them.

maintainers should acknowledge the report privately, agree on a disclosure timeline with the reporter and coordinate any public advisory with the corrective change. credit reporters according to their preference.
