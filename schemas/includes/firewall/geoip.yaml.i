geoip:
  kind: node
  anchor: true
  description: Maintain country, region and autonomous system address ranges from DB-IP
  children:

    country:
      kind: leaf_node
      multi: true
      description: Country to include in this group
      validators:
        geoip-country: {}
      suggestors:
        geoip-countries: {}
      hints:
        country: Uppercase country code (US, CA, GB); XK is Kosovo, ZZ is unlocated/reserved

    region:
      kind: leaf_node
      multi: true
      description: Named region to include in this group
      validators:
        geoip-region: {}
      suggestors:
        geoip-regions: {}
      hints:
        region: Continent or named collection of countries

    asn:
      kind: leaf_node
      multi: true
      description: Include address ranges attributed to this autonomous system
      validators:
        integer-range: {minimum: 1, maximum: 4294967295}
      hints:
        asn: Decimal autonomous system number
