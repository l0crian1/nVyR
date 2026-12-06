# GeoIP address-groups

Address-groups select countries and regions from [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) and autonomous systems from [DB-IP ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite). DB-IP publishes both datasets monthly. nVyR checks the configured feeds daily at midnight in the router's timezone.

## Configuration

```text
set firewall group address-group ipv4 NORTH_AMERICA geoip country US country CA
set firewall group address-group ipv6 NORTH_AMERICA geoip country US country CA

set firewall ipv4 input filter rule 10 action drop source-address-group NORTH_AMERICA
set firewall ipv6 input filter rule 10 action drop source-address-group NORTH_AMERICA

commit
```

Use `geoip asn 13335` to include the address ranges DB-IP attributes to AS13335.
Supply ASNs as decimal numbers from 1 to 4294967295. Countries, regions and ASNs
within one group are additive. Overlaps count once. A valid ASN with no ranges
in the database contributes zero addresses.

```text
set firewall group address-group ipv4 EDGE geoip region european-union asn 13335
set firewall group address-group ipv6 EDGE geoip asn 13335 asn 15169
run show firewall geoip region european-union
```

Country codes are uppercase and have completion suggestions. Multiple countries are combined in one group.
A GeoIP group cannot also contain configured addresses or use packet-learned `dynamic` membership.
Normal group references, negation, descriptions, counters, and last-used tracking remain available.

## Download failures and boot behavior

The first apply attempts to download and validate the database. If that download fails
and no cache exists, the commit succeeds and prints a warning. Only the missing dataset contributes no ranges. A mixed group still includes available data from the other dataset.
The scheduled or manual updater populates them after a successful download. Empty groups
have no country matches, so a rule blocking selected countries will not block those
addresses until data is available. `commit check` never downloads the database.

Subsequent configuration changes use the persistent cache in `/config/geoip/` without
contacting DB-IP. Boot recovery also uses the cache and never attempts a download;
if no cache exists, it logs a warning for each missing dataset.
An existing corrupt or unreadable cache still reports
an error. Keep the cache directory with your router backups. The initial download
needs working DNS and HTTPS access to DB-IP; boot uses the cache before interfaces
are configured.

## Updates and status

```text
update firewall geoip

show firewall geoip
```

Updating requires net-admin access; operators can view status. The manual command and
`nvyr-geoip-update.timer` use the same updater. With no configured GeoIP groups, neither downloads anything.
The timer catches up after a missed midnight run. A busy commit or rollback prevents the update;
retry the manual command afterward, or wait for the next scheduled run.

The updater reads DB-IP's published SHA-1 for each **uncompressed CSV**, downloads a changed
generation, and validates its checksum, records, and address ranges before loading it. An unchanged
checksum leaves the sets untouched. A failed download retains that feed's last applied data. An available feed can still refresh.
A rejected nftables transaction preserves all previously installed memberships. Status distinguishes downloaded and applied releases.
Downloads are bounded to 32 MiB compressed, 128 MiB expanded, and two million records.

Only groups that depend on a changed dataset refresh. The updater replaces their
elements together in a single nftables transaction, including bridge-table copies.
Country-only groups use the existing country cache. ASN data is stored independently
under `/config/geoip/asn/` and fetched only when selected. Referencing chains, rule
counters, and set identities remain intact. Replaced elements start fresh element
counters and last-used values. Immutable downloaded generations are
retained in the cache. GeoIP addresses are runtime data, not individual entries in saved configuration.

All non-dynamic address-groups use nftables interval auto-merge, including ordinary configured
addresses. Packet-learned dynamic groups keep individual entries and independent expiration times.

## Attribution

IP Geolocation by [DB-IP](https://db-ip.com). Country Lite and ASN Lite data are licensed under
[Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/).
nVyR selects country ranges and merges adjacent/overlapping ranges when loading them into nftables.
Geolocation describes DB-IP's country classification, not a guarantee of a user's physical location.

## Regions

`geoip region` accepts continents and named country collections. Use
`show firewall geoip region european-union` to list the exact codes and names.
Regions expand locally using the Country Lite cache. A group includes the union
of its selected countries and regions.

The seven continents follow [GeoNames countryInfo](https://download.geonames.org/export/dump/countryInfo.txt)
([attribution](https://www.geonames.org/export/)). Kosovo belongs to Europe.
Unlocated/reserved addresses are available through `country ZZ`. The packaged
region definitions also include:

- `us-canada-mexico` selects exactly US, CA and MX.
- `central-america`, `caribbean` and `latin-america-and-caribbean` follow [UN M49](https://unstats.un.org/unsd/methodology/m49/). Central America includes Mexico.
- `european-union` uses the [EU member-state codes](https://european-union.europa.eu/principles-countries-history/eu-countries_en). `european-economic-area` adds [Iceland, Liechtenstein and Norway](https://www.efta.int/eea-relations-eu/eea-institutions-two-pillar-structure/eea-efta-states). Separately coded territories are only selected if their code is listed.
- `nordic-region` includes the eight [Nordic countries and territories](https://www.norden.org/en/information/facts-about-nordic-countries).
- `asean` uses the eleven [ASEAN member states](https://asean.org/about-asean/), including Timor-Leste.

Region membership ships with nVyR. The DB-IP refresh updates the associated address ranges.
