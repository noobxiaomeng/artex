package vulnintel

import "testing"

func TestSplitProductVersion(t *testing.T) {
	tests := []struct {
		in, product, version string
	}{
		{"Tomcat 8.5.38", "tomcat", "8.5.38"},
		{"nginx/1.25.3", "nginx", "1.25.3"},
		{"Apache-HTTPD/2.4.49 (Ubuntu)", "apache httpd ubuntu", "2.4.49"},
		{"Grafana 8.0.0-beta1", "grafana", "8.0.0-beta1"},
		{"Spring 5.3.0-RC1.", "spring", "5.3.0-RC1"},
		{"  Tomcat   8.5.38  ", "tomcat", "8.5.38"},
		{"tomcat", "tomcat", ""},
		{"Windows Server 2019", "windows server 2019", ""},
		{"8.5.38", "", "8.5.38"},
		{"v2.4.49", "", "2.4.49"},
		{"", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			product, version := SplitProductVersion(tt.in)
			if product != tt.product || version != tt.version {
				t.Fatalf("SplitProductVersion(%q) = (%q, %q), want (%q, %q)", tt.in, product, version, tt.product, tt.version)
			}
		})
	}
}
