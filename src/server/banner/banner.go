package banner

import (
	"strings"

	common "github.com/webappsgo/tachyonci/src/common/banner"
	"github.com/webappsgo/tachyonci/src/common/i18n"
)

type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionURL        string
	I2PURL          string
	SMTPAddress     string
	AdminToken      string
	SetupURL        string
	Lang            string
	Color           bool
}

func serverBanner(info ServerBannerInfo) common.Banner {
	t := func(key string) string { return i18n.T(info.Lang, key) }
	modeIcon := "🔒"
	if strings.HasPrefix(info.AppMode, "development") || strings.HasPrefix(info.AppMode, "debug") {
		modeIcon = "🔧"
	}
	result := common.Banner{Micro: info.AppName, Color: info.Color}
	result.Groups = append(result.Groups,
		[]common.Line{{Plain: info.AppName + " · " + info.Version, Fancy: "🚀 " + info.AppName + " · 📦 " + info.Version}},
		[]common.Line{{Icon: modeIcon, Plain: t("cli.running_in_mode_label") + ": " + info.AppMode}},
	)
	var overlays []common.Line
	for _, item := range []struct{ icon, key, value string }{
		{"🧅", "cli.banner_onion_label", info.OnionURL},
		{"🔗", "cli.banner_i2p_label", info.I2PURL},
		{"📧", "cli.banner_smtp_label", info.SMTPAddress},
	} {
		if item.value != "" {
			overlays = append(overlays, common.Line{Icon: item.icon, Plain: t(item.key) + ": " + item.value})
		}
	}
	if len(overlays) > 0 {
		result.Groups = append(result.Groups, overlays)
	}
	var tail []common.Line
	for _, url := range info.URLs {
		tail = append(tail, common.Line{Icon: "📡", Plain: t("cli.banner_listening_label") + " " + url})
	}
	tail = append(tail, common.Line{Icon: "✅", Plain: t("cli.banner_started_label") + " " + info.StartupDatetime})
	result.Groups = append(result.Groups, tail)
	if len(info.URLs) > 0 {
		result.Micro += " " + info.URLs[0]
	}
	if info.AdminToken != "" {
		result.After = append(result.After, t("cli.banner_admin_token_label")+": "+info.AdminToken)
	}
	if info.SetupURL != "" {
		result.After = append(result.After, t("cli.banner_setup_url_label")+": "+info.SetupURL)
	}
	return result
}

func PrintServerStartupBanner(info ServerBannerInfo) {
	common.Print(serverBanner(info))
}
