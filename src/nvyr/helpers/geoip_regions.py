"""Bundled country codes for GeoIP region selection. See docs/users/firewall-geoip.md for sources."""

# GeoNames countryInfo.txt SHA-256 79f8f59ea01cbb40438bf1856dd6c2ff201f03f8fc72d0530b2646aaf603ef04.
# UN M49 groups use territory codes individually. EU and EEA use member-state codes.
REGIONS = {
    'africa': (
        'AO BF BI BJ BW CD CF CG CI CM CV DJ DZ EG EH ER ET GA GH GM GN GQ GW KE KM LR LS '
        'LY MA MG ML MR MU MW MZ NA NE NG RE RW SC SD SH SL SN SO SS ST SZ TD TG TN TZ UG '
        'YT ZA ZM ZW'
    ).split(),
    'antarctica': 'AQ BV GS HM TF'.split(),
    'asean': 'BN ID KH LA MM MY PH SG TH TL VN'.split(),
    'asia': (
        'AE AF AM AZ BD BH BN BT CC CN GE HK ID IL IN IO IQ IR JO JP KG KH KP KR KW KZ LA '
        'LB LK MM MN MO MV MY NP OM PH PK PS QA SA SG SY TH TJ TM TR TW UZ VN YE'
    ).split(),
    'caribbean': (
        'AG AI AW BB BL BQ BS CU CW DM DO GD GP HT JM KN KY LC MF MQ MS PR SX TC TT VC VG '
        'VI'
    ).split(),
    'central-america': 'BZ CR GT HN MX NI PA SV'.split(),
    'europe': (
        'AD AL AT AX BA BE BG BY CH CY CZ DE DK EE ES FI FO FR GB GG GI GR HR HU IE IM IS '
        'IT JE LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS RU SE SI SJ SK SM UA VA XK'
    ).split(),
    'european-economic-area': (
        'AT BE BG CY CZ DE DK EE ES FI FR GR HR HU IE IS IT LI LT LU LV MT NL NO PL PT RO '
        'SE SI SK'
    ).split(),
    'european-union': 'AT BE BG CY CZ DE DK EE ES FI FR GR HR HU IE IT LT LU LV MT NL PL PT RO SE SI SK'.split(),
    'latin-america-and-caribbean': (
        'AG AI AR AW BB BL BO BQ BR BS BV BZ CL CO CR CU CW DM DO EC FK GD GF GP GS GT GY '
        'HN HT JM KN KY LC MF MQ MS MX NI PA PE PR PY SR SV SX TC TT UY VC VE VG VI'
    ).split(),
    'nordic-region': 'AX DK FI FO GL IS NO SE'.split(),
    'north-america': (
        'AG AI AW BB BL BM BQ BS BZ CA CR CU CW DM DO GD GL GP GT HN HT JM KN KY LC MF MQ '
        'MS MX NI PA PM PR SV SX TC TT US VC VG VI'
    ).split(),
    'oceania': (
        'AS AU CK CX FJ FM GU KI MH MP NC NF NR NU NZ PF PG PN PW SB TK TL TO TV UM VU WF '
        'WS'
    ).split(),
    'south-america': 'AR BO BR CL CO EC FK GF GY PE PY SR UY VE'.split(),
    'us-canada-mexico': 'CA MX US'.split(),
}
