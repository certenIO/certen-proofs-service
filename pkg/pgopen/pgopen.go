// Package pgopen opens a PostgreSQL database by the address in a setting. sql.Open does not read the address: with this driver the first connection does, and
// its error quotes the whole address with the password. Here the address is read at once, and the error names the setting only.
package pgopen

import (
	"database/sql"
	"fmt"

	"github.com/lib/pq"
)

// Open reads the address and makes no connection. setting is the name under which an operator finds the address.
func Open(setting, address string) (*sql.DB, error) {
	c, err := pq.NewConnector(address)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read: it is no address of a PostgreSQL database", setting)
	}
	return sql.OpenDB(c), nil
}
