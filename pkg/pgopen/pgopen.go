// Package pgopen opens a PostgreSQL database by the address in a setting. sql.Open does not read the address: with this driver the first connection does, and
// its error quotes the whole address with the password. Here the address is read at once, and the error names the setting only.
package pgopen

import (
	"context"
	"database/sql"
	"errors"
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

// Texts gives the one column of text that a query has.
func Texts(ctx context.Context, db *sql.DB, query string, args ...any) ([]string, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var x string
		if err := rows.Scan(&x); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// Refused tells the server's own refusal of a login, a database, a table or a right from a server that is away or busy.
func Refused(err error) bool {
	var e *pq.Error
	return errors.As(err, &e) && (e.Code.Class() == "28" || e.Code.Class() == "3D" || e.Code.Class() == "42")
}
