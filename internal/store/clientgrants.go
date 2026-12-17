package store

import "context"

// CountActiveGrantsByClient counts each client's grants that are neither revoked nor
// expired, in one query: the admin console's clients list shows them. Clients without any
// are left out of the map.
func (s *Store) CountActiveGrantsByClient(ctx context.Context) (map[string]int64, error) {
	var rows []struct {
		ClientID string
		N        int64
	}
	err := s.q(ctx).Model(&Grant{}).Select("client_id, COUNT(*) AS n").
		Where("realm = ? AND revoked_at IS NULL AND absolute_expires_at > ?", s.realm, now()).
		Group("client_id").Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make(map[string]int64, len(rows))
	for _, r := range rows {
		out[r.ClientID] = r.N
	}
	return out, nil
}
