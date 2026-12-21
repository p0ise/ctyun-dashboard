package ecloud

import "ctyun-dashboard/internal/config"

// CheckInputs calls the same local validators as login, ticket minting and
// desktop decoding. The decoder is optional until the authorized list arrives.
func CheckInputs() map[string]error {
	_, login := LoadCredentials()
	_, csap := readCSAPRequestKey()
	_, ini := GetCSAPKey("")
	_, desktop := config.ReadUAS("ecloud-desktop.json")
	return map[string]error{"credentials": login, "csap": csap, "publicINI": ini, "desktop": desktop}
}
