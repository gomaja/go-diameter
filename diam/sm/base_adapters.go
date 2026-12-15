package sm

import "github.com/gomaja/go-diameter/diam/internal/base"

func rawBaseSettings(cfg *Settings) base.Settings {
	return base.Settings{
		OriginHost:                  cfg.OriginHost,
		OriginRealm:                 cfg.OriginRealm,
		VendorID:                    cfg.VendorID,
		ProductName:                 cfg.ProductName,
		OriginStateID:               cfg.OriginStateID,
		FirmwareRevision:            cfg.FirmwareRevision,
		HostIPAddresses:             cfg.HostIPAddresses,
		SupportedVendorID:           cfg.SupportedVendorID,
		AuthApplicationID:           cfg.AuthApplicationID,
		AcctApplicationID:           cfg.AcctApplicationID,
		VendorSpecificApplicationID: cfg.VendorSpecificApplicationID,
	}
}

func baseSettings(cfg *Settings) base.Settings {
	return base.Settings{
		OriginHost:                  cfg.OriginHost,
		OriginRealm:                 cfg.OriginRealm,
		VendorID:                    cfg.VendorID,
		ProductName:                 cfg.ProductName,
		OriginStateID:               cfg.OriginStateID,
		FirmwareRevision:            cfg.FirmwareRevision,
		HostIPAddresses:             base.CloneAddresses(cfg.HostIPAddresses),
		SupportedVendorID:           base.CloneAVPs(cfg.SupportedVendorID),
		AuthApplicationID:           base.CloneAVPs(cfg.AuthApplicationID),
		AcctApplicationID:           base.CloneAVPs(cfg.AcctApplicationID),
		VendorSpecificApplicationID: base.CloneAVPs(cfg.VendorSpecificApplicationID),
	}
}
