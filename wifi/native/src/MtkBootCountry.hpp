// SPDX-License-Identifier: ISC
#pragma once

// ISO 3166-1 alpha-2 country codes from the IANA time zone database's iso3166.tab.
inline bool mtkBootCountry(const char *value, char (&selected)[3]) {
    static constexpr char codes[] =
        "ADAEAFAGAIALAMAOAQARASATAUAWAXAZBABBBDBEBFBGBHBIBJBLBMBNBOBQBRBS"
        "BTBVBWBYBZCACCCDCFCGCHCICKCLCMCNCOCRCUCVCWCXCYCZDEDJDKDMDODZECEE"
        "EGEHERESETFIFJFKFMFOFRGAGBGDGEGFGGGHGIGLGMGNGPGQGRGSGTGUGWGYHKHM"
        "HNHRHTHUIDIEILIMINIOIQIRISITJEJMJOJPKEKGKHKIKMKNKPKRKWKYKZLALBLC"
        "LILKLRLSLTLULVLYMAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZNA"
        "NCNENFNGNINLNONPNRNUNZOMPAPEPFPGPHPKPLPMPNPRPSPTPWPYQARERORSRURW"
        "SASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSVSXSYSZTCTDTFTGTHTJTKTLTMTNTO"
        "TRTTTVTWTZUAUGUMUSUYUZVAVCVEVGVIVNVUWFWSYEYTZAZMZW";
    if (!value || !value[0] || !value[1] || value[2]) return false;
    char cc[2];
    for (unsigned i = 0; i < 2; ++i) {
        const char c = value[i];
        cc[i] = c >= 'a' && c <= 'z' ? char(c - 'a' + 'A') : c;
    }
    for (unsigned i = 0; i + 1 < sizeof(codes) - 1; i += 2) {
        if (codes[i] == cc[0] && codes[i+1] == cc[1]) {
            selected[0] = cc[0]; selected[1] = cc[1]; selected[2] = 0;
            return true;
        }
    }
    return false;
}
