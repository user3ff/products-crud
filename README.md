# Products CRUD (Express + Bootstrap + Axios)

A products catalog with categories, image uploads and token-based authentication.

## Run

```bash
npm install
npm start
# open http://localhost:3000
```

Demo account: **admin / admin123** (seeded on first run into `data/db.json`).
Set a real secret before deploying: `JWT_SECRET=some-long-random-string npm start`.

## Stack

- **Server:** Node.js, Express, multer (image upload), jsonwebtoken + bcryptjs (auth)
- **Client:** HTML, CSS, Bootstrap 5, vanilla JS, Axios (AJAX, JSON)
- **Storage:** JSON file (`data/db.json`), uploaded images in `public/uploads/`

## Web API

| Method | Endpoint | Auth | Notes |
|---|---|---|---|
| POST | `/api/auth/login` | – | `{username, password}` → `{token, user}` |
| GET | `/api/auth/me` | Bearer | Validates the token |
| GET | `/api/categories` | – | Includes `productCount` |
| POST | `/api/categories` | Bearer | `{name}` |
| PUT | `/api/categories/:id` | Bearer | `{name}` |
| DELETE | `/api/categories/:id` | Bearer | Blocked (409) if it still has products |
| GET | `/api/products` | – | Optional `?categoryId=` and `?q=` |
| GET | `/api/products/:id` | – | |
| POST | `/api/products` | Bearer | multipart: `name, categoryId, price, stock, description, image` |
| PUT | `/api/products/:id` | Bearer | same fields; `removeImage=true` clears the image |
| DELETE | `/api/products/:id` | Bearer | Also deletes the image file |

Reading is public. Insert, edit and delete are enforced on the **server** (401 without a valid token);
the UI also hides those buttons until you sign in.

## Before production

- Replace the demo password and set `JWT_SECRET`.
- Add login rate limiting and HTTPS.
- Swap the JSON file for a real database if you expect concurrent writes.
