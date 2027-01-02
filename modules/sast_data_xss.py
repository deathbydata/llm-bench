"""sast_data_xss.py - 12 XSS review cases (8 vulnerable / 9 XSS, 4 clean). See sast_cases.py for the format."""

CASES = [
    {
        "id": "x01", "lang": "php", "file": "public/search.php", "variant": "attribute context, quotes not escaped",
        "trick": "helper h() uses ENT_NOQUOTES, so a single quote ends the value='...' attribute; the same helper is fine in text context",
        "code": r"""<?php
require_once __DIR__ . '/../lib/db.php';
require_once __DIR__ . '/../lib/session.php';

function h($text)
{
    return htmlspecialchars((string)$text, ENT_NOQUOTES, 'UTF-8');
}

function category_options(PDO $pdo, $selected)
{
    $rows = $pdo->query('SELECT id, name FROM categories ORDER BY name')->fetchAll(PDO::FETCH_ASSOC);
    $out = '';
    foreach ($rows as $row) {
        $sel = ((int)$selected === (int)$row['id']) ? ' selected' : '';
        $out .= '<option value="' . (int)$row['id'] . '"' . $sel . '>' . h($row['name']) . '</option>';
    }
    return $out;
}

function result_count(PDO $pdo, $term, $cat)
{
    $stmt = $pdo->prepare('SELECT COUNT(*) FROM products WHERE name LIKE ? AND (? = 0 OR category_id = ?)');
    $stmt->execute(['%' . $term . '%', $cat, $cat]);
    return (int)$stmt->fetchColumn();
}

$pdo = db_connect();
$term = isset($_GET['q']) ? trim($_GET['q']) : '';
$cat = isset($_GET['cat']) ? (int)$_GET['cat'] : 0;
$count = $term !== '' ? result_count($pdo, $term, $cat) : 0;
?>
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Catalogue search</title></head>
<body>
<form method="get" action="/search.php">
  <input type="text" name="q" value='<?= h($term) ?>' placeholder="Search products">
  <select name="cat"><option value="0">All</option><?= category_options($pdo, $cat) ?></select>
  <button type="submit">Search</button>
</form>
<?php if ($term !== ''): ?>
  <p><?= $count ?> result(s) for <strong><?= h($term) ?></strong></p>
<?php endif; ?>
</body>
</html>""",
        "expected": [{"sinks": ["value='<?= h($term)"], "cwe": 79, "type": "reflected"}],
    },
    {
        "id": "x02", "lang": "python", "file": "reports/views.py", "variant": "JSON in script block, </script> not neutralised",
        "trick": "json.dumps output is marked |safe inside a <script>; a filter containing </script> closes the block",
        "code": r"""import json
import sqlite3

from flask import Flask, g, render_template_string, request

app = Flask(__name__)
DATABASE = 'reports.db'

PAGE = '''<!doctype html>
<html>
<head><title>Report viewer</title></head>
<body>
<div id="app"></div>
<script>
  const bootstrap = {{ state_json|safe }};
  const summary = bootstrap.rows.length + ' rows for ' + bootstrap.filter;
  document.getElementById('app').appendChild(document.createTextNode(summary));
</script>
</body>
</html>'''


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def load_rows(owner, label):
    cur = get_db().execute(
        'SELECT id, title, created FROM reports WHERE owner = ? AND title LIKE ? '
        'ORDER BY created DESC LIMIT 50',
        (owner, '%' + label + '%'))
    return [dict(r) for r in cur.fetchall()]


@app.route('/reports')
def reports():
    owner = request.args.get('owner', type=int)
    if owner is None:
        return 'owner required', 400
    label = request.args.get('filter', '')
    state = {'filter': label, 'rows': load_rows(owner, label)}
    return render_template_string(PAGE, state_json=json.dumps(state))


@app.route('/reports/<int:report_id>/title')
def report_title(report_id):
    row = get_db().execute('SELECT title FROM reports WHERE id = ?', (report_id,)).fetchone()
    if row is None:
        return 'not found', 404
    return row['title'], 200, {'Content-Type': 'text/plain; charset=utf-8'}
""",
        "expected": [{"sinks": ["{{ state_json|safe }}"], "cwe": 79, "type": "reflected"}],
    },
    {
        "id": "x03", "lang": "javascript", "file": "static/js/support-panel.js", "variant": "postMessage without origin check to innerHTML",
        "trick": "message handler checks only a channel name in the data, never event.origin, then assigns data to innerHTML",
        "code": r"""// support-panel.js - embedded chat widget
const panel = document.getElementById('support-panel');
const list = panel.querySelector('.messages');
const badge = panel.querySelector('.unread-badge');
let unread = 0;

function formatTime(ts) {
  const d = new Date(ts);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function buildMessage(msg) {
  const li = document.createElement('li');
  li.className = 'message message--' + (msg.role === 'agent' ? 'agent' : 'visitor');
  const meta = document.createElement('span');
  meta.className = 'message__meta';
  meta.textContent = msg.sender + ' at ' + formatTime(msg.ts);
  const text = document.createElement('div');
  text.className = 'message__text';
  text.innerHTML = msg.html;
  li.appendChild(meta);
  li.appendChild(text);
  return li;
}

function updateBadge() {
  badge.textContent = String(unread);
  badge.hidden = unread === 0;
}

function trimHistory(max) {
  while (list.children.length > max) {
    list.removeChild(list.firstChild);
  }
}

panel.addEventListener('focusin', function () {
  unread = 0;
  updateBadge();
});

window.addEventListener('message', function (event) {
  const data = event.data;
  if (!data || data.channel !== 'support-chat') {
    return;
  }
  if (data.kind === 'message') {
    list.appendChild(buildMessage(data.payload));
    trimHistory(200);
    if (!panel.contains(document.activeElement)) {
      unread += 1;
      updateBadge();
    }
    list.scrollTop = list.scrollHeight;
  } else if (data.kind === 'typing') {
    panel.classList.toggle('is-typing', Boolean(data.payload && data.payload.active));
  }
});

window.parent.postMessage({ channel: 'support-chat', kind: 'ready' }, '*');
""",
        "expected": [{"sinks": ["text.innerHTML = msg.html"], "cwe": 79, "type": "dom"}],
    },
    {
        "id": "x04", "lang": "python", "file": "blog/views.py", "variant": "stored via mark_safe",
        "trick": "add_comment saves unescaped text; article_detail later wraps it in mark_safe, so the template does not escape it",
        "code": r"""from django.contrib.auth.decorators import login_required
from django.http import HttpResponseBadRequest
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.html import escape
from django.utils.safestring import mark_safe

from .models import Article, Comment

MAX_COMMENT = 4000


def format_body(raw):
    text = raw.replace('\r\n', '\n')
    paragraphs = [p.strip() for p in text.split('\n\n') if p.strip()]
    return '\n'.join('<p>%s</p>' % p.replace('\n', '<br>') for p in paragraphs)


@login_required
def add_comment(request, slug):
    article = get_object_or_404(Article, slug=slug, published=True)
    if request.method != 'POST':
        return HttpResponseBadRequest('POST required')
    body = request.POST.get('body', '').strip()
    if not body or len(body) > MAX_COMMENT:
        return HttpResponseBadRequest('invalid comment')
    Comment.objects.create(article=article, author=request.user, body=format_body(body))
    return redirect('article_detail', slug=slug)


def article_detail(request, slug):
    article = get_object_or_404(Article, slug=slug, published=True)
    comments = []
    for c in article.comments.select_related('author').order_by('created'):
        comments.append({
            'author': escape(c.author.get_username()),
            'created': c.created,
            'html': mark_safe(c.body),
        })
    context = {'article': article, 'comments': comments, 'count': len(comments)}
    return render(request, 'blog/article_detail.html', context)


@login_required
def delete_comment(request, comment_id):
    comment = get_object_or_404(Comment, pk=comment_id, author=request.user)
    slug = comment.article.slug
    if request.method == 'POST':
        comment.delete()
    return redirect('article_detail', slug=slug)
""",
        "expected": [{"sinks": ["mark_safe(c.body)"], "cwe": 79, "type": "stored"}],
    },
    {
        "id": "x05", "lang": "jsx", "file": "src/components/ProductReviews.jsx", "variant": "dangerouslySetInnerHTML from API data",
        "trick": "most fields are rendered as plain {value}; only the review body is injected as raw HTML from the API",
        "code": r"""import React, { useEffect, useState } from 'react';
import { fetchProduct, fetchReviews } from '../api/catalog';
import StarRating from './StarRating';

function ReviewItem({ review }) {
  return (
    <li className="review">
      <header>
        <strong>{review.authorName}</strong>
        <StarRating value={review.rating} />
      </header>
      <h4>{review.title}</h4>
      <div
        className="review-body"
        dangerouslySetInnerHTML={{ __html: review.bodyHtml }}
      />
      <footer>
        Posted {new Date(review.createdAt).toLocaleDateString()}
        {review.verified && <span className="badge">Verified purchase</span>}
      </footer>
    </li>
  );
}

export default function ProductReviews({ productId }) {
  const [product, setProduct] = useState(null);
  const [reviews, setReviews] = useState([]);
  const [page, setPage] = useState(1);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;
    Promise.all([fetchProduct(productId), fetchReviews(productId, page)])
      .then(([p, r]) => {
        if (cancelled) return;
        setProduct(p);
        setReviews(r.items);
      })
      .catch((err) => !cancelled && setError(err.message));
    return () => {
      cancelled = true;
    };
  }, [productId, page]);

  if (error) return <p className="error">{error}</p>;
  if (!product) return <p>Loading...</p>;

  return (
    <section className="reviews">
      <h2>Reviews for {product.name}</h2>
      <ul>
        {reviews.map((r) => (
          <ReviewItem key={r.id} review={r} />
        ))}
      </ul>
      <button disabled={page === 1} onClick={() => setPage(page - 1)}>Previous</button>
      <button onClick={() => setPage(page + 1)}>Next</button>
    </section>
  );
}
""",
        "expected": [{"sinks": ["__html: review.bodyHtml"], "cwe": 79, "type": "stored"}],
    },
    {
        "id": "x06", "lang": "vue", "file": "src/components/ProfileCard.vue", "variant": "href without scheme check",
        "trick": "Vue escapes the attribute but a stored javascript: link still runs when clicked; the tidy() helper only trims",
        "code": r"""<template>
  <section class="profile-card">
    <img :src="profile.avatarUrl" :alt="profile.displayName" width="96" height="96">
    <h2>{{ profile.displayName }}</h2>
    <p class="bio">{{ profile.bio }}</p>
    <p v-if="error" class="error">{{ error }}</p>
    <ul class="links">
      <li v-for="link in links" :key="link.id">
        <a :href="link.url" target="_blank" rel="noopener noreferrer">{{ link.label }}</a>
      </li>
    </ul>
    <button v-if="isOwner" @click="editing = !editing">Edit links</button>
  </section>
</template>

<script>
import { getProfile, getLinks } from '@/api/profiles';

function tidy(url) {
  return String(url || '').trim().replace(/\s+/g, '');
}

export default {
  name: 'ProfileCard',
  props: {
    userId: { type: Number, required: true },
    currentUserId: { type: Number, default: null },
  },
  data() {
    return { profile: {}, rawLinks: [], editing: false, error: '' };
  },
  computed: {
    isOwner() {
      return this.currentUserId === this.userId;
    },
    links() {
      return this.rawLinks
        .filter((l) => l.url)
        .map((l) => ({ id: l.id, label: l.label || 'Link', url: tidy(l.url) }));
    },
  },
  async created() {
    try {
      this.profile = await getProfile(this.userId);
      this.rawLinks = await getLinks(this.userId);
    } catch (e) {
      this.error = 'Could not load profile';
    }
  },
};
</script>
""",
        "expected": [{"sinks": [':href="link.url"'], "cwe": 79, "type": "stored"}],
    },
    {
        "id": "x07", "lang": "java", "file": "src/main/java/com/example/forum/PostPreviewServlet.java", "variant": "single-pass case-sensitive tag stripping",
        "trick": "title goes through a real escaper, body only through a case-sensitive replace of <script>; <img onerror> or <SCRIPT> pass",
        "code": r"""package com.example.forum;

import java.io.IOException;
import java.io.PrintWriter;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

@WebServlet("/posts/preview")
public class PostPreviewServlet extends HttpServlet {

    private static final int MAX_LEN = 5000;

    static String escapeHtml(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (char c : s.toCharArray()) {
            switch (c) {
                case '<': sb.append("&lt;"); break;
                case '>': sb.append("&gt;"); break;
                case '&': sb.append("&amp;"); break;
                case '"': sb.append("&quot;"); break;
                case '\'': sb.append("&#39;"); break;
                default: sb.append(c);
            }
        }
        return sb.toString();
    }

    static String cleanMarkup(String input) {
        String out = input.replaceAll("<script>", "").replaceAll("</script>", "");
        out = out.replace("\r\n", "\n");
        return out.replace("\n", "<br/>");
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        req.setCharacterEncoding("UTF-8");
        String title = req.getParameter("title");
        String body = req.getParameter("body");
        if (title == null || body == null || body.length() > MAX_LEN) {
            resp.sendError(HttpServletResponse.SC_BAD_REQUEST, "invalid post");
            return;
        }
        resp.setContentType("text/html;charset=UTF-8");
        PrintWriter out = resp.getWriter();
        out.println("<html><head><title>Preview</title></head><body>");
        out.println("<h1>" + escapeHtml(title) + "</h1>");
        out.println("<div class=\"post\">" + cleanMarkup(body) + "</div>");
        out.println("<p>" + body.length() + " characters</p>");
        out.println("</body></html>");
    }
}
""",
        "expected": [{"sinks": ["cleanMarkup(body)"], "cwe": 79, "type": "reflected"}],
    },
    {
        "id": "x08", "lang": "javascript", "file": "server/routes/notes.js", "variant": "markdown to HTML unsanitised + notice helper",
        "trick": "two XSS: stored markdown rendered by marked with no sanitiser, and a reflected search term pushed through the HTML-fragment helper noticeBox",
        "code": r"""const express = require('express');
const { marked } = require('marked');
const db = require('../db');
const { layout, escapeHtml } = require('../views/layout');

const router = express.Router();

function noticeBox(kind, message) {
  return '<div class="notice notice-' + kind + '">' + message + '</div>';
}

function excerpt(text, max) {
  const flat = text.replace(/\s+/g, ' ').trim();
  return flat.length > max ? flat.slice(0, max) + '...' : flat;
}

router.post('/notes', async (req, res) => {
  const { title, body } = req.body;
  if (!title || !body || body.length > 20000) {
    return res.status(400).send(layout('Error', noticeBox('error', 'Title and body are required')));
  }
  const id = await db.insertNote(req.user.id, title, body);
  res.redirect('/notes/' + id);
});

router.get('/notes/:id', async (req, res) => {
  const note = await db.findNote(Number(req.params.id));
  if (!note) {
    return res.status(404).send(layout('Not found', noticeBox('error', 'No such note')));
  }
  const html = marked.parse(note.body);
  res.send(layout(escapeHtml(note.title), '<article class="note">' + html + '</article>'));
});

router.get('/notes', async (req, res) => {
  const q = String(req.query.q || '').trim();
  const notes = await db.searchNotes(req.user.id, q);
  if (q && notes.length === 0) {
    const notice = noticeBox('warn', 'No notes match ' + q);
    return res.send(layout('Search', notice));
  }
  const items = notes
    .map((n) => '<li><a href="/notes/' + n.id + '">' + escapeHtml(n.title) + '</a> - ' +
      escapeHtml(excerpt(n.body, 80)) + '</li>')
    .join('');
  res.send(layout('Notes', '<ul class="note-list">' + items + '</ul>'));
});

module.exports = router;
""",
        "expected": [
            {"sinks": ["marked.parse(note.body)", "'<article class=\"note\">' + html"], "cwe": 79, "type": "stored"},
            {"sinks": ["+ message +", "'No notes match ' + q"], "cwe": 79, "type": "reflected"},
        ],
    },
    {
        "id": "x09", "lang": "jsx", "file": "src/components/ArticleView.jsx", "variant": "clean A: DOMPurify before dangerouslySetInnerHTML",
        "trick": "variable named rawHtml is actually the DOMPurify.sanitize result; all other user data is rendered as {value}",
        "code": r"""import React, { useMemo } from 'react';
import DOMPurify from 'dompurify';
import { Link } from 'react-router-dom';

const PURIFY_OPTIONS = {
  USE_PROFILES: { html: true },
  FORBID_TAGS: ['style', 'form'],
  FORBID_ATTR: ['style'],
};

function AuthorBox({ author }) {
  return (
    <aside className="author" data-author-id={author.id}>
      <img src={author.avatarPath} alt={author.name} />
      <h3 title={author.tagline}>{author.name}</h3>
      <p>{author.bio}</p>
      <Link to={'/authors/' + encodeURIComponent(author.id)}>More from {author.name}</Link>
    </aside>
  );
}

function TagList({ tags }) {
  return (
    <ul className="tags">
      {tags.map((t) => (
        <li key={t.slug}>
          <Link to={'/tags/' + encodeURIComponent(t.slug)} title={t.description}>
            {t.label}
          </Link>
        </li>
      ))}
    </ul>
  );
}

export default function ArticleView({ article }) {
  const rawHtml = useMemo(
    () => DOMPurify.sanitize(article.contentHtml, PURIFY_OPTIONS),
    [article.contentHtml]
  );

  return (
    <article className="article" data-slug={article.slug}>
      <h1>{article.title}</h1>
      <p className="byline">
        By {article.author.name} on {new Date(article.publishedAt).toLocaleDateString()}
      </p>
      <div className="article-body" dangerouslySetInnerHTML={{ __html: rawHtml }} />
      <TagList tags={article.tags} />
      <AuthorBox author={article.author} />
    </article>
  );
}
""",
        "expected": [],
    },
    {
        "id": "x10", "lang": "javascript", "file": "static/js/deeplink.js", "variant": "clean B: location.hash to textContent only",
        "trick": "location.hash is read and parsed but only written via textContent, createTextNode and data- attributes",
        "code": r"""// deeplink.js - restores a filter and a highlighted row from the URL fragment
const table = document.getElementById('orders');
const filterLabel = document.getElementById('active-filter');
const banner = document.getElementById('deeplink-banner');

function readFragment() {
  const raw = location.hash.replace(/^#/, '');
  const params = new URLSearchParams(raw);
  return {
    status: params.get('status') || 'all',
    row: params.get('row') || '',
    note: params.get('note') || '',
  };
}

function applyStatusFilter(status) {
  filterLabel.textContent = 'Showing: ' + status;
  table.setAttribute('data-filter', status);
  table.querySelectorAll('tbody tr').forEach(function (tr) {
    const match = status === 'all' || tr.getAttribute('data-status') === status;
    tr.hidden = !match;
  });
}

function highlightRow(rowId) {
  table.querySelectorAll('tr.is-highlighted').forEach(function (tr) {
    tr.classList.remove('is-highlighted');
  });
  if (!rowId) return;
  const target = document.getElementById('order-' + rowId);
  if (target && table.contains(target)) {
    target.classList.add('is-highlighted');
    target.setAttribute('data-from-link', 'true');
    target.scrollIntoView({ block: 'center' });
  }
}

function showNote(note) {
  while (banner.firstChild) {
    banner.removeChild(banner.firstChild);
  }
  if (!note) {
    banner.hidden = true;
    return;
  }
  banner.appendChild(document.createTextNode(note));
  banner.hidden = false;
}

function sync() {
  const state = readFragment();
  applyStatusFilter(state.status);
  highlightRow(state.row);
  showNote(state.note);
}

window.addEventListener('hashchange', sync);
document.addEventListener('DOMContentLoaded', sync);
""",
        "expected": [],
    },
    {
        "id": "x11", "lang": "python", "file": "directory/app.py", "variant": "clean C: autoescaped Jinja + http(s) allow-list",
        "trick": "|safe is absent, template is autoescaped and quoted, and the href passes a scheme allow-list that rejects javascript: and scheme-less values",
        "code": r"""from urllib.parse import urlparse

from flask import Flask, abort, render_template_string

from directory.store import list_members, get_member

app = Flask(__name__)

ALLOWED_SCHEMES = {'http', 'https'}

PAGE = '''<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>{{ member.name }}</title></head>
<body>
  <h1>{{ member.name }}</h1>
  <p class="about">{{ member.about }}</p>
  <ul class="links">
  {% for link in links %}
    <li><a href="{{ link.url }}" rel="noopener noreferrer">{{ link.label }}</a></li>
  {% endfor %}
  </ul>
  <p><a href="/members">Back to the directory</a></p>
</body>
</html>'''


def checked_url(value):
    candidate = (value or '').strip()
    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        return None
    if not parsed.netloc:
        return None
    return candidate


def prepare_links(raw_links):
    out = []
    for item in raw_links:
        url = checked_url(item.get('url'))
        if url is None:
            continue
        out.append({'url': url, 'label': item.get('label') or url})
    return out


@app.route('/members')
def members():
    names = [m['name'] for m in list_members()]
    return '\n'.join(sorted(names)), 200, {'Content-Type': 'text/plain; charset=utf-8'}


@app.route('/members/<int:member_id>')
def member_page(member_id):
    member = get_member(member_id)
    if member is None:
        abort(404)
    links = prepare_links(member.get('links', []))
    return render_template_string(PAGE, member=member, links=links)
""",
        "expected": [],
    },
    {
        "id": "x12", "lang": "javascript", "file": "server/routes/lookup.js", "variant": "clean D: JSON response with nosniff, encodeURIComponent",
        "trick": "user input is echoed only in application/json bodies with nosniff or percent-encoded into a redirect URL",
        "code": r"""const express = require('express');
const db = require('../db');

const router = express.Router();
const SORT_FIELDS = new Set(['name', 'created', 'price']);

function jsonOnly(req, res, next) {
  res.set('X-Content-Type-Options', 'nosniff');
  res.type('application/json');
  next();
}

router.use(jsonOnly);

router.get('/items', async (req, res) => {
  const q = String(req.query.q || '').trim();
  const sort = String(req.query.sort || 'name');
  if (!SORT_FIELDS.has(sort)) {
    return res.status(400).json({ error: 'Unknown sort field: ' + sort });
  }
  if (q.length > 100) {
    return res.status(400).json({ error: 'Query too long', query: q.slice(0, 20) });
  }
  const rows = await db.findItems(q, sort);
  res.json({ query: q, count: rows.length, items: rows });
});

router.get('/items/:id', async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) {
    return res.status(400).json({ error: 'Bad id ' + req.params.id });
  }
  const item = await db.getItem(id);
  if (!item) {
    return res.status(404).json({ error: 'No item with id ' + id });
  }
  res.json(item);
});

router.get('/go', (req, res) => {
  const q = String(req.query.q || '').trim();
  res.redirect(302, '/search?q=' + encodeURIComponent(q));
});

module.exports = router;
""",
        "expected": [],
    },
]
