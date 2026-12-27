"""Published local reference strategies for delivery markets."""
from dataclasses import dataclass


REFERENCE_MARKETS = {
    "AU": ("australia", "Australian"), "BE": ("belgium", "Belgium"),
    "BR": ("brazil", "Brazil"), "CZ": ("czechia", "Czech"),
    "DK": ("denmark", "Danish"), "EE": ("estonia", "Estonian"),
    "ES": ("spain", "Spanish"), "FR": ("france", "French"),
    "GB": ("great_britain", "GreatBritain"), "HK": ("hong_kong", "HongKong"),
    "HR": ("croatia", "Croatian"), "IS": ("iceland", "Icelandic"), "JP": ("japan", "Japanese"),
    "LT": ("lithuania", "Lithuanian"), "LU": ("luxembourg", "Luxembourg"),
    "LV": ("latvia", "Latvian"), "NL": ("netherlands", "Netherlands"),
    "NO": ("norway", "Norwegian"), "NZ": ("newzealand", "NewZealand"),
    "PL": ("poland", "Polish"), "SG": ("singapore", "Singapore"),
    "SI": ("slovenia", "Slovenian"), "SK": ("slovakia", "Slovak"), "UY": ("uruguay", "Uruguayan"),
}


@dataclass(frozen=True)
class GridMarket:
    module: str
    size_m: int = 1000
    crs: str = "EPSG:3035"


GRID_MARKETS = {
    "AT": GridMarket("austria"), "BG": GridMarket("bulgaria"),
    "CA": GridMarket("canada", crs="EPSG:3347"),
    "CH": GridMarket("switzerland", 200, "EPSG:2056"),
    "CL": GridMarket("chile", crs="EPSG:6933"), "CY": GridMarket("cyprus"),
    "DE": GridMarket("germany", 200), "EC": GridMarket("ecuador", crs="EPSG:6933"), "EL": GridMarket("greece"),
    "FI": GridMarket("finland"), "HU": GridMarket("hungary"), "IE": GridMarket("ireland"),
    "IL": GridMarket("israel", 250, "EPSG:2039"), "IT": GridMarket("italy"), "KE": GridMarket("kenya", crs="EPSG:6933"),
    "MX": GridMarket("mexico", crs="EPSG:6372"), "PT": GridMarket("portugal"),
    "RO": GridMarket("romania"), "RS": GridMarket("serbia"), "SE": GridMarket("sweden"),
    "TW": GridMarket("taiwan", 250, "EPSG:6933"),
    "US": GridMarket("united_states", crs="EPSG:2163"),
    "ZA": GridMarket("south_africa", crs="EPSG:6933"),
}
