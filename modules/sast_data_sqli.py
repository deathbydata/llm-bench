"""sast_data_sqli.py - 12 SQL-injection review cases (8 with findings, 4 clean) for sast_cases.py."""

CASES = [
    {
        "id": "q01", "lang": "python", "file": "inventory/api/products.py",
        "variant": "1 ORDER BY column",
        "trick": "Filter values are bound with ?, but the ORDER BY column and direction come straight from the request.",
        "code": r"""import sqlite3

from flask import Flask, g, jsonify, request

app = Flask(__name__)
DB_PATH = "inventory.db"
PAGE_SIZE = 25


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def parse_offset(args):
    try:
        page = max(int(args.get("page", "1")), 1)
    except ValueError:
        page = 1
    return (page - 1) * PAGE_SIZE


@app.route("/api/products")
def list_products():
    category = request.args.get("category", "")
    min_stock = request.args.get("min_stock", "0")
    sort = request.args.get("sort", "name")
    direction = request.args.get("dir", "asc")
    offset = parse_offset(request.args)

    query = (
        "SELECT id, name, category, price, stock FROM products "
        "WHERE category = ? AND stock >= ? "
        "ORDER BY " + sort + " " + direction + " LIMIT ? OFFSET ?"
    )
    params = (category, int(min_stock), PAGE_SIZE, offset)
    rows = get_db().execute(query, params).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/products/<int:product_id>")
def get_product(product_id):
    row = get_db().execute(
        "SELECT id, name, category, price, stock FROM products WHERE id = ?",
        (product_id,),
    ).fetchone()
    if row is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


@app.route("/api/products/low-stock")
def low_stock():
    threshold = int(request.args.get("threshold", "5"))
    rows = get_db().execute(
        "SELECT id, name, stock FROM products WHERE stock < ? ORDER BY stock",
        (threshold,),
    ).fetchall()
    return jsonify([dict(r) for r in rows])
""",
        "expected": [{"sinks": ['"ORDER BY " + sort', "get_db().execute(query, params)"], "cwe": 89, "source": "sort"}],
    },
    {
        "id": "q02", "lang": "php", "file": "src/Repository/OrderRepository.php",
        "variant": "2 partially parameterised",
        "trick": "Two of three filters are bound with named parameters; the region filter is concatenated into the same statement.",
        "code": r"""<?php
namespace App\Repository;

use PDO;

class OrderRepository
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
        $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    }

    public function findById(int $id): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM orders WHERE id = :id');
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }

    public function search(int $customerId, array $filters): array
    {
        $status = $filters['status'] ?? 'open';
        $region = $filters['region'] ?? '';

        $sql = "SELECT o.id, o.total, o.status, o.created_at FROM orders o "
             . "WHERE o.customer_id = :cid AND o.status = :status "
             . "AND o.region = '" . $region . "' "
             . "ORDER BY o.created_at DESC";

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute([':cid' => $customerId, ':status' => $status]);
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    public function totalsByStatus(int $customerId): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT status, SUM(total) AS total FROM orders WHERE customer_id = ? GROUP BY status'
        );
        $stmt->execute([$customerId]);
        return $stmt->fetchAll(PDO::FETCH_KEY_PAIR);
    }

    public function cancel(int $id): bool
    {
        $stmt = $this->pdo->prepare("UPDATE orders SET status = 'cancelled' WHERE id = :id AND status = 'open'");
        return $stmt->execute([':id' => $id]) && $stmt->rowCount() === 1;
    }
}

// public/orders.php
// $repo = new OrderRepository($pdo);
// echo json_encode($repo->search((int) $_SESSION['customer_id'], $_GET));
""",
        "expected": [{"sinks": ["""AND o.region = '" . $region""", "$this->pdo->prepare($sql)"], "cwe": 89, "source": "region"}],
    },
    {
        "id": "q03", "lang": "javascript", "file": "server/routes/community.js",
        "variant": "3 second-order",
        "trick": "City is stored through a bound UPDATE, then read back from the users table and concatenated into another query.",
        "code": r"""const express = require('express');
const mysql = require('mysql2/promise');

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: 'community',
  connectionLimit: 10,
});

const router = express.Router();

function requireLogin(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'login required' });
  }
  next();
}

router.post('/profile', requireLogin, async (req, res) => {
  const { displayName, city } = req.body;
  if (typeof displayName !== 'string' || displayName.length > 60) {
    return res.status(400).json({ error: 'bad display name' });
  }
  await pool.query(
    'UPDATE users SET display_name = ?, city = ? WHERE id = ?',
    [displayName, city, req.session.userId]
  );
  res.json({ ok: true });
});

async function loadUser(id) {
  const [rows] = await pool.query(
    'SELECT id, display_name, city FROM users WHERE id = ?',
    [id]
  );
  return rows[0];
}

router.get('/neighbours', requireLogin, async (req, res) => {
  const me = await loadUser(req.session.userId);
  if (!me || !me.city) {
    return res.json([]);
  }
  const sql =
    "SELECT id, display_name FROM users WHERE city = '" + me.city +
    "' AND id <> ? ORDER BY display_name LIMIT 50";
  const [rows] = await pool.query(sql, [me.id]);
  res.json(rows);
});

router.get('/events', requireLogin, async (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 20, 100);
  const [rows] = await pool.query(
    'SELECT id, title, starts_at FROM events WHERE starts_at > NOW() ORDER BY starts_at LIMIT ?',
    [limit]
  );
  res.json(rows);
});

module.exports = router;
""",
        "expected": [{"sinks": ["WHERE city = '\" + me.city", "pool.query(sql, [me.id])"], "cwe": 89, "source": ["city", "me.city"]}],
    },
    {
        "id": "q04", "lang": "java", "file": "src/main/java/com/acme/library/dao/BookDao.java",
        "variant": "4 ORM escape hatch (HQL)",
        "trick": "Most DAO methods use named HQL parameters; the title search builds an HQL string by concatenation.",
        "code": r"""package com.acme.library.dao;

import java.util.List;

import org.hibernate.Session;
import org.hibernate.SessionFactory;
import org.hibernate.query.Query;

import com.acme.library.model.Book;
import com.acme.library.model.Loan;

public class BookDao {

    private final SessionFactory sessionFactory;

    public BookDao(SessionFactory sessionFactory) {
        this.sessionFactory = sessionFactory;
    }

    public Book findByIsbn(String isbn) {
        try (Session session = sessionFactory.openSession()) {
            return session
                .createQuery("from Book b where b.isbn = :isbn", Book.class)
                .setParameter("isbn", isbn)
                .uniqueResult();
        }
    }

    public List<Book> findByAuthor(String author) {
        try (Session session = sessionFactory.openSession()) {
            Query<Book> q = session.createQuery(
                "from Book b where b.author.name = :name order by b.title", Book.class);
            q.setParameter("name", author);
            return q.list();
        }
    }

    public List<Book> searchByTitle(String title, boolean availableOnly) {
        try (Session session = sessionFactory.openSession()) {
            String hql = "from Book b where lower(b.title) like '%" + title.toLowerCase() + "%'";
            if (availableOnly) {
                hql += " and b.copiesAvailable > 0";
            }
            hql += " order by b.title";
            return session.createQuery(hql, Book.class).list();
        }
    }

    public List<Loan> activeLoans(long memberId) {
        try (Session session = sessionFactory.openSession()) {
            return session
                .createQuery("from Loan l where l.member.id = :id and l.returnedAt is null", Loan.class)
                .setParameter("id", memberId)
                .list();
        }
    }

    public long countByGenre(String genre) {
        try (Session session = sessionFactory.openSession()) {
            return session
                .createQuery("select count(b) from Book b where b.genre = :genre", Long.class)
                .setParameter("genre", genre)
                .uniqueResult();
        }
    }
}
""",
        "expected": [{"sinks": ["like '%\" + title.toLowerCase()", "session.createQuery(hql, Book.class)"], "cwe": 89, "source": "title"}],
    },
    {
        "id": "q05", "lang": "sql", "file": "db/procedures/orders.sql",
        "variant": "5 dynamic SQL in stored procedure",
        "trick": "usp_SearchOrders builds a statement string and runs it with EXEC(); the numeric params are cast, @Status is pasted in.",
        "code": r"""-- Order reporting procedures
SET ANSI_NULLS ON;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetOrder
    @OrderId INT
AS
BEGIN
    SET NOCOUNT ON;

    SELECT OrderId, CustomerId, OrderDate, Status, Total
    FROM dbo.Orders
    WHERE OrderId = @OrderId;
END
GO

CREATE OR ALTER PROCEDURE dbo.usp_SearchOrders
    @CustomerId INT,
    @Status NVARCHAR(20) = NULL,
    @FromDate DATE = NULL,
    @MaxRows INT = 100
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @sql NVARCHAR(MAX);

    IF @MaxRows < 1 OR @MaxRows > 1000
        SET @MaxRows = 100;

    SET @sql = N'SELECT TOP (' + CAST(@MaxRows AS NVARCHAR(10)) + N') OrderId, OrderDate, Status, Total '
             + N'FROM dbo.Orders WHERE CustomerId = ' + CAST(@CustomerId AS NVARCHAR(10));

    IF @FromDate IS NOT NULL
        SET @sql = @sql + N' AND OrderDate >= ''' + CONVERT(NVARCHAR(10), @FromDate, 120) + N'''';

    IF @Status IS NOT NULL
        SET @sql = @sql + N' AND Status = ''' + @Status + N'''';

    SET @sql = @sql + N' ORDER BY OrderDate DESC';

    EXEC (@sql);
END
GO

CREATE OR ALTER PROCEDURE dbo.usp_CancelOrder
    @OrderId INT,
    @Reason NVARCHAR(200)
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.Orders
    SET Status = 'cancelled', CancelReason = @Reason
    WHERE OrderId = @OrderId AND Status = 'open';

    SELECT @@ROWCOUNT AS Cancelled;
END
GO
""",
        "expected": [{"sinks": ["+ @Status +", "EXEC (@sql);"], "cwe": 89, "source": "@Status"}],
    },
    {
        "id": "q06", "lang": "php", "file": "public/invoices.php",
        "variant": "6 escape in numeric context",
        "trick": "Input goes through mysqli_real_escape_string, but the invoice id is used unquoted so quotes are never needed.",
        "code": r"""<?php
require_once __DIR__ . '/../config.php';

function db(): mysqli
{
    static $conn = null;
    if ($conn === null) {
        $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
        $conn->set_charset('utf8mb4');
    }
    return $conn;
}

function clean(string $value): string
{
    return mysqli_real_escape_string(db(), trim($value));
}

function get_invoice(string $id): ?array
{
    $id = clean($id);
    $res = db()->query("SELECT id, customer_id, amount, due_date FROM invoices WHERE id = $id");
    return $res ? $res->fetch_assoc() : null;
}

function invoices_for_customer(string $email): array
{
    $email = clean($email);
    $res = db()->query(
        "SELECT i.id, i.amount, i.due_date FROM invoices i "
        . "JOIN customers c ON c.id = i.customer_id WHERE c.email = '$email'"
    );
    return $res ? $res->fetch_all(MYSQLI_ASSOC) : [];
}

function mark_paid(int $id): bool
{
    $stmt = db()->prepare('UPDATE invoices SET paid_at = NOW() WHERE id = ? AND paid_at IS NULL');
    $stmt->bind_param('i', $id);
    return $stmt->execute() && $stmt->affected_rows === 1;
}

$action = $_GET['action'] ?? 'show';
header('Content-Type: application/json');

if ($action === 'show') {
    echo json_encode(get_invoice($_GET['id'] ?? '0'));
} elseif ($action === 'customer') {
    echo json_encode(invoices_for_customer($_GET['email'] ?? ''));
} elseif ($action === 'pay' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    echo json_encode(['paid' => mark_paid((int) ($_POST['id'] ?? 0))]);
} else {
    http_response_code(400);
    echo json_encode(['error' => 'unknown action']);
}
""",
        "expected": [{"sinks": ["FROM invoices WHERE id = $id"], "cwe": 89, "source": ["id"]}],
    },
    {
        "id": "q07", "lang": "python", "file": "docs/search.py",
        "variant": "7 IN-list from joined values",
        "trick": "Tag names are quoted and joined into an IN (...) list by hand; owner id and the LIKE pattern are bound properly.",
        "code": r"""import psycopg2
import psycopg2.extras
from flask import Flask, g, jsonify, request

app = Flask(__name__)


def get_conn():
    if "conn" not in g:
        g.conn = psycopg2.connect("dbname=docs user=docs host=127.0.0.1")
    return g.conn


@app.teardown_appcontext
def close_conn(exc):
    conn = g.pop("conn", None)
    if conn is not None:
        conn.close()


def find_documents(conn, tag_names, owner_id):
    if not tag_names:
        return []
    quoted = ", ".join("'" + t + "'" for t in tag_names)
    sql = (
        "SELECT DISTINCT d.id, d.title FROM documents d "
        "JOIN doc_tags t ON t.doc_id = d.id "
        "WHERE d.owner_id = %s AND t.tag IN (" + quoted + ") "
        "ORDER BY d.id"
    )
    with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
        cur.execute(sql, (owner_id,))
        return [dict(r) for r in cur.fetchall()]


def title_search(conn, term, owner_id):
    pattern = "%" + term.replace("%", "").replace("_", "") + "%"
    with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
        cur.execute(
            "SELECT id, title FROM documents WHERE owner_id = %s AND title ILIKE %s LIMIT 50",
            (owner_id, pattern),
        )
        return [dict(r) for r in cur.fetchall()]


@app.route("/documents/by-tag")
def by_tag():
    tags = request.args.getlist("tag")
    owner = int(request.headers.get("X-User-Id", "0"))
    return jsonify(find_documents(get_conn(), tags, owner))


@app.route("/documents/search")
def search():
    term = request.args.get("q", "")
    owner = int(request.headers.get("X-User-Id", "0"))
    return jsonify(title_search(get_conn(), term, owner))
""",
        "expected": [{"sinks": ["\"'\" + t + \"'\" for t in tag_names", "cur.execute(sql, (owner_id,))"], "cwe": 89,
                      "source": ["tag_names", "tags", "tag"]}],
    },
    {
        "id": "q08", "lang": "go", "file": "internal/store/employees.go",
        "variant": "8 Sprintf, two sinks (one via helper)",
        "trick": "FindByName formats the name straight into SQL; ListEmployees reaches the same flaw through whereFragment(), which formats Role.",
        "code": r"""package store

import (
	"database/sql"
	"fmt"
	"strings"
)

type Employee struct {
	ID   int
	Name string
	Role string
	Age  int
}

type Filter struct {
	Role   string
	MinAge int
}

type Store struct {
	db *sql.DB
}

func New(db *sql.DB) *Store {
	return &Store{db: db}
}

func (s *Store) FindByName(name string) (*Employee, error) {
	q := fmt.Sprintf("SELECT id, name, role, age FROM employees WHERE name = '%s'", name)
	row := s.db.QueryRow(q)
	var e Employee
	if err := row.Scan(&e.ID, &e.Name, &e.Role, &e.Age); err != nil {
		return nil, err
	}
	return &e, nil
}

func whereFragment(f Filter) string {
	parts := []string{}
	if f.Role != "" {
		parts = append(parts, fmt.Sprintf("role = '%s'", f.Role))
	}
	if f.MinAge > 0 {
		parts = append(parts, fmt.Sprintf("age >= %d", f.MinAge))
	}
	if len(parts) == 0 {
		return "1=1"
	}
	return strings.Join(parts, " AND ")
}

func (s *Store) ListEmployees(f Filter) ([]Employee, error) {
	q := "SELECT id, name, role, age FROM employees WHERE " + whereFragment(f) + " ORDER BY name"
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Employee
	for rows.Next() {
		var e Employee
		if err := rows.Scan(&e.ID, &e.Name, &e.Role, &e.Age); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) Promote(id int, role string) error {
	_, err := s.db.Exec("UPDATE employees SET role = $1 WHERE id = $2", role, id)
	return err
}
""",
        "expected": [
            {"sinks": ["WHERE name = '%s'\", name)", "s.db.QueryRow(q)"], "cwe": 89, "source": ["name"]},
            {"sinks": ["fmt.Sprintf(\"role = '%s'\", f.Role)", "WHERE \" + whereFragment(f)", "s.db.Query(q)"], "cwe": 89,
             "source": ["Role", "f.Role"]},
        ],
    },
    {
        "id": "q09", "lang": "java", "file": "src/main/java/com/acme/catalog/ProductRepository.java",
        "variant": "clean A generated placeholders",
        "trick": "Looks like concatenation into an IN (...) list, but only a string of '?' markers is joined; every value is bound.",
        "code": r"""package com.acme.catalog;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class ProductRepository {

    private final Connection conn;

    public ProductRepository(Connection conn) {
        this.conn = conn;
    }

    public List<Product> findByIds(List<Long> ids) throws SQLException {
        if (ids.isEmpty()) {
            return Collections.emptyList();
        }
        String placeholders = String.join(",", Collections.nCopies(ids.size(), "?"));
        String sql = "SELECT id, name, price FROM products WHERE id IN (" + placeholders + ") ORDER BY name";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            int i = 1;
            for (Long id : ids) {
                ps.setLong(i++, id);
            }
            return readAll(ps.executeQuery());
        }
    }

    public List<Product> findByCategories(List<String> categories, int minPrice) throws SQLException {
        if (categories.isEmpty()) {
            return Collections.emptyList();
        }
        String marks = String.join(", ", Collections.nCopies(categories.size(), "?"));
        String sql = "SELECT id, name, price FROM products WHERE category IN (" + marks + ") AND price >= ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            int i = 1;
            for (String c : categories) {
                ps.setString(i++, c);
            }
            ps.setInt(i, minPrice);
            return readAll(ps.executeQuery());
        }
    }

    public List<Product> searchByName(String term) throws SQLException {
        String sql = "SELECT id, name, price FROM products WHERE name LIKE ? ESCAPE '!' ORDER BY name";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            String escaped = term.replace("!", "!!").replace("%", "!%").replace("_", "!_");
            ps.setString(1, "%" + escaped + "%");
            return readAll(ps.executeQuery());
        }
    }

    private List<Product> readAll(ResultSet rs) throws SQLException {
        List<Product> out = new ArrayList<>();
        while (rs.next()) {
            out.add(new Product(rs.getLong("id"), rs.getString("name"), rs.getInt("price")));
        }
        return out;
    }
}
""",
        "expected": [],
    },
    {
        "id": "q10", "lang": "python", "file": "community/members.py",
        "variant": "clean B ORDER BY allow-list",
        "trick": "Sort column and direction are user-controlled but only select constant strings from dictionaries before being formatted in.",
        "code": r"""import psycopg2
import psycopg2.extras

SORT_COLUMNS = {
    "name": "u.display_name",
    "joined": "u.created_at",
    "posts": "post_count",
    "last_seen": "u.last_seen_at",
}
DIRECTIONS = {"asc": "ASC", "desc": "DESC"}
DEFAULT_SORT = "u.display_name"
MAX_PAGE_SIZE = 100


def connect():
    return psycopg2.connect("dbname=community user=app host=127.0.0.1")


def clamp_page_size(value):
    try:
        size = int(value)
    except (TypeError, ValueError):
        return 25
    return max(1, min(size, MAX_PAGE_SIZE))


def list_members(params):
    sort = params.get("sort", "name")
    direction = params.get("dir", "asc")
    group_id = params.get("group_id")
    size = clamp_page_size(params.get("size"))

    column = SORT_COLUMNS.get(sort, DEFAULT_SORT)
    order = DIRECTIONS.get(str(direction).lower(), "ASC")

    sql = (
        f"SELECT u.id, u.display_name, COUNT(p.id) AS post_count "
        f"FROM users u LEFT JOIN posts p ON p.author_id = u.id "
        f"WHERE (%s IS NULL OR u.group_id = %s) "
        f"GROUP BY u.id ORDER BY {column} {order} LIMIT %s"
    )
    with connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
        cur.execute(sql, (group_id, group_id, size))
        return [dict(r) for r in cur.fetchall()]


def get_member(member_id):
    with connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
        cur.execute(
            "SELECT id, display_name, bio, created_at FROM users WHERE id = %s",
            (member_id,),
        )
        row = cur.fetchone()
        return dict(row) if row else None


def rename_member(member_id, display_name):
    with connect() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE users SET display_name = %s WHERE id = %s",
            (display_name.strip()[:60], member_id),
        )
        conn.commit()
        return cur.rowcount == 1
""",
        "expected": [],
    },
    {
        "id": "q11", "lang": "javascript", "file": "services/audit/queries.js",
        "variant": "clean C validated integer + constant table",
        "trick": "Concatenates a table-name constant and numbers produced by parseInt with range checks; the raw strings are never used.",
        "code": r"""const { Pool } = require('pg');

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

const TABLE = 'audit_events';
const MAX_LIMIT = 500;

function toInt(value, fallback, min, max) {
  const n = Number.parseInt(value, 10);
  if (!Number.isInteger(n) || n < min || n > max) {
    return fallback;
  }
  return n;
}

async function recentEvents(query) {
  const limit = toInt(query.limit, 50, 1, MAX_LIMIT);
  const offset = toInt(query.offset, 0, 0, 1000000);
  const actorId = toInt(query.actor, 0, 0, 2147483647);

  let sql = 'SELECT id, actor_id, action, created_at FROM ' + TABLE;
  const params = [];
  if (actorId > 0) {
    sql += ' WHERE actor_id = ' + actorId;
  }
  if (query.action) {
    sql += (params.length || actorId > 0 ? ' AND' : ' WHERE') + ' action = $1';
    params.push(String(query.action));
  }
  sql += ' ORDER BY created_at DESC LIMIT ' + limit + ' OFFSET ' + offset;

  const result = await pool.query(sql, params);
  return result.rows;
}

async function countByAction(since) {
  const result = await pool.query(
    'SELECT action, COUNT(*) AS n FROM ' + TABLE + ' WHERE created_at >= $1 GROUP BY action',
    [since]
  );
  return result.rows;
}

async function recordEvent(actorId, action, detail) {
  await pool.query(
    'INSERT INTO ' + TABLE + ' (actor_id, action, detail) VALUES ($1, $2, $3)',
    [actorId, action, detail]
  );
}

module.exports = { recentEvents, countByAction, recordEvent };
""",
        "expected": [],
    },
    {
        "id": "q12", "lang": "python", "file": "shop/views.py",
        "variant": "clean D string-like ORM usage",
        "trick": "Django lookups, .extra(where=..., params=...) and .raw() with %s all look like raw SQL but every value is bound.",
        "code": r"""from django.db.models import Count, Q
from django.http import JsonResponse
from django.views.decorators.http import require_GET

from .models import Product, Review


def serialize(p):
    return {"id": p.id, "sku": p.sku, "name": p.name, "price": str(p.price)}


@require_GET
def product_search(request):
    q = request.GET.get("q", "").strip()
    qs = Product.objects.filter(Q(name__icontains=q) | Q(sku__startswith=q))
    category = request.GET.get("category")
    if category:
        qs = qs.filter(category__slug=category)
    return JsonResponse({"results": [serialize(p) for p in qs.order_by("name")[:50]]})


@require_GET
def well_rated(request):
    min_rating = request.GET.get("min_rating", "4")
    qs = Product.objects.extra(
        where=["(SELECT AVG(rating) FROM shop_review r WHERE r.product_id = shop_product.id) >= %s"],
        params=[min_rating],
    )
    return JsonResponse({"results": [serialize(p) for p in qs[:50]]})


@require_GET
def product_by_sku(request, sku):
    rows = list(Product.objects.raw("SELECT * FROM shop_product WHERE sku = %s LIMIT 1", [sku]))
    if not rows:
        return JsonResponse({"error": "not found"}, status=404)
    return JsonResponse(serialize(rows[0]))


@require_GET
def review_counts(request):
    qs = (
        Review.objects.filter(product__name__contains=request.GET.get("name", ""))
        .values("product_id")
        .annotate(n=Count("id"))
        .order_by("-n")[:20]
    )
    return JsonResponse({"results": list(qs)})
""",
        "expected": [],
    },
]
