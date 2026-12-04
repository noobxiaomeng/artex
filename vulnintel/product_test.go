package vulnintel

import (
	"reflect"
	"testing"
)

func TestProductKey(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"Spring Boot", "spring boot"},
		{"spring_boot", "spring boot"},
		{"Apache-HTTPD", "apache httpd"},
		{"PHP", "php"},
		{"", ""},
		{"   ", ""},
		{"Nginx/1.25", "nginx 1 25"},
		{"  VMware   vCenter  ", "vmware vcenter"},
	}
	for _, tt := range tests {
		if got := ProductKey(tt.in); got != tt.want {
			t.Errorf("ProductKey(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestProductMatches(t *testing.T) {
	tokens := func(s string) []string { return ProductTokens(ProductKey(s)) }
	tests := []struct {
		name string
		term string
		key  string
		want bool
	}{
		{"完全相同", "tomcat", "tomcat", true},
		{"产品键多一个厂商词也算", "tomcat", "apache tomcat", true},
		{"指纹多一个厂商词也算", "apache tomcat", "tomcat", true},
		{"各有对方没有的词不算", "apache airflow", "apache tomcat", false},
		{"子串不算", "java", "javascript", false},
		{"没有交集不算", "nginx", "tomcat", false},
		{"空的不算", "", "tomcat", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ProductMatches(tokens(tt.term), tokens(tt.key)); got != tt.want {
				t.Fatalf("ProductMatches(%q, %q) = %v, want %v", tt.term, tt.key, got, tt.want)
			}
		})
	}
}

func TestCandidateKeys(t *testing.T) {
	tests := []struct {
		term string
		want []string
	}{
		{"httpd", []string{"httpd", "apache http server"}},
		{"tomcat", []string{"tomcat"}},
		{"exchange", []string{"exchange", "exchange server"}},
	}
	for _, tt := range tests {
		if got := CandidateKeys(tt.term); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("CandidateKeys(%q) = %v, want %v", tt.term, got, tt.want)
		}
	}
}
