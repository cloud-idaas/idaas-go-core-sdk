package http

import (
	"net"
	"strings"
)

var instanceMetadataHosts = map[string]struct{}{
	// Alibaba Cloud ECS
	"100.100.100.200": {},
	// AWS EC2 / Azure IMDS (IPv4 and IPv6)
	"169.254.169.254": {},
	"fd00:ec2::254":   {},
	// Tencent Cloud CVM
	"metadata.tencentyun.com": {},
	"169.254.0.23":            {},
	"169.254.10.10":           {},
	// GCP VM
	"metadata.google.internal": {},
	"fd20:ce::254":             {},
}

func isInstanceMetadataHost(hostname string) bool {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	_, ok := instanceMetadataHosts[host]
	return ok
}
