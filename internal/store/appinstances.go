package store

import "context"

// AppInstance is a copy of a client's app on one device that proved what it is (app
// attestation), known by its DPoP key. Later it proves itself again more cheaply: an Apple
// device with the attested key (PublicKey, whose Counter only goes up), an Android one with
// the DPoP key itself, as long as Google hasn't revoked its chain (Serials).
type AppInstance struct {
	ID           string `gorm:"column:id;primaryKey"` // a hash of the realm, the client and the DPoP key's thumbprint
	Realm        string `gorm:"column:realm;not null"`
	ClientID     string `gorm:"column:client_id;not null"`
	Platform     string `gorm:"column:platform;not null"` // apple or android
	App          string `gorm:"column:app;not null"`      // the app ID or package
	PublicKey    []byte `gorm:"column:public_key"`
	Counter      int64  `gorm:"column:counter;not null;default:0"`
	Serials      string `gorm:"column:serials;not null;default:''"`        // space-separated, hex
	Certificates string `gorm:"column:certificates;not null;default:''"`   // of the Android app: SHA-256, space-separated
	Development  bool   `gorm:"column:development;not null;default:false"` // an Apple development key
	CreatedAt    int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
	SeenAt       int64  `gorm:"column:seen_at;not null;index:app_instances_seen"`
}

func (AppInstance) TableName() string { return "app_instances" }

func (s *Store) appInstanceID(clientID, jkt string) string {
	return Hash(s.realm + "\x00" + clientID + "\x00" + jkt)
}

// PutAppInstance records the attested app that holds the DPoP key jkt, in place of what was
// known of it.
func (s *Store) PutAppInstance(ctx context.Context, jkt string, x AppInstance) error {
	x.ID, x.Realm, x.CreatedAt, x.SeenAt = s.appInstanceID(x.ClientID, jkt), s.realm, now(), now()
	return s.q(ctx).Clauses(upsert([]string{"id"}, "platform", "app", "public_key", "counter", "serials", "certificates", "development", "created_at", "seen_at")).Create(&x).Error
}

// AppInstance is the client's attested app that holds the DPoP key jkt.
func (s *Store) AppInstance(ctx context.Context, clientID, jkt string) (*AppInstance, error) {
	var x AppInstance
	if err := s.q(ctx).Take(&x, "id = ? AND realm = ?", s.appInstanceID(clientID, jkt), s.realm).Error; err != nil {
		return nil, notFound(err)
	}
	return &x, nil
}

// AppInstanceSeen records that the app proved itself again, with its key's counter now at
// counter. It reports false if the counter was there already (a signature used twice).
func (s *Store) AppInstanceSeen(ctx context.Context, x *AppInstance, counter int64) (bool, error) {
	q := s.q(ctx).Model(&AppInstance{}).Where("id = ?", x.ID)
	if counter > 0 {
		q = q.Where("counter < ?", counter)
	}
	res := q.Updates(map[string]any{"counter": counter, "seen_at": now()})
	return res.RowsAffected > 0, res.Error
}
