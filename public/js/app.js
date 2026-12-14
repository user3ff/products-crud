/* Products client: Bootstrap UI + Axios (AJAX) calls to the JSON web API */
(function () {
  'use strict';

  /* ---------- Axios instance ---------- */
  const http = axios.create({ baseURL: '/api' });

  http.interceptors.request.use((cfg) => {
    const token = localStorage.getItem('token');
    if (token) cfg.headers.Authorization = 'Bearer ' + token;
    return cfg;
  });

  http.interceptors.response.use(
    (r) => r,
    (err) => {
      // Token expired/invalid while signed in -> sign out and ask to sign in again
      if (err.response && err.response.status === 401 && localStorage.getItem('token')) {
        signOut();
        toast('Your session ended. Sign in again to continue.', 'danger');
        showModal('loginModal');
      }
      return Promise.reject(err);
    }
  );

  const errMsg = (err) =>
    (err.response && err.response.data && err.response.data.error) || err.message || 'Request failed.';

  /* ---------- Helpers ---------- */
  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const money = (n) => '$' + Number(n).toFixed(2);

  const PLACEHOLDER =
    'data:image/svg+xml;utf8,' +
    encodeURIComponent(
      '<svg xmlns="http://www.w3.org/2000/svg" width="400" height="300" viewBox="0 0 400 300">' +
        '<rect width="400" height="300" fill="#e9ece6"/>' +
        '<g fill="none" stroke="#9aa59a" stroke-width="6" stroke-linejoin="round">' +
        '<rect x="150" y="105" width="100" height="90" rx="6"/><path d="M150 135h100"/></g></svg>'
    );

  const modal = (id) => bootstrap.Modal.getOrCreateInstance($(id));
  const showModal = (id) => modal(id).show();
  const hideModal = (id) => modal(id).hide();

  function toast(message, kind) {
    const el = $('toast');
    el.className = 'toast align-items-center border-0 text-bg-' + (kind || 'success');
    $('toastBody').textContent = message;
    bootstrap.Toast.getOrCreateInstance(el, { delay: 3000 }).show();
  }

  function showError(id, message) {
    const el = $(id);
    el.textContent = message;
    el.classList.remove('d-none');
  }
  const clearError = (id) => $(id).classList.add('d-none');

  /* ---------- State ---------- */
  let categories = [];
  let products = [];

  /* ---------- Auth UI ---------- */
  const isSignedIn = () => !!localStorage.getItem('token');

  function renderAuth() {
    const on = isSignedIn();
    document.querySelectorAll('.auth-only').forEach((el) => el.classList.toggle('d-none', !on));
    $('btnShowLogin').classList.toggle('d-none', on);
    $('btnLogout').classList.toggle('d-none', !on);
    const who = $('whoami');
    who.classList.toggle('d-none', !on);
    who.textContent = on ? 'Signed in as ' + (localStorage.getItem('username') || '') : '';
    renderProducts(); // action buttons depend on auth
  }

  function signOut() {
    localStorage.removeItem('token');
    localStorage.removeItem('username');
    renderAuth();
  }

  $('btnShowLogin').addEventListener('click', () => {
    clearError('loginError');
    showModal('loginModal');
  });

  $('btnLogout').addEventListener('click', () => {
    signOut();
    toast('Signed out.');
  });

  $('loginModal').addEventListener('shown.bs.modal', () => $('loginUser').focus());

  $('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearError('loginError');
    try {
      const { data } = await http.post('/auth/login', {
        username: $('loginUser').value,
        password: $('loginPass').value
      });
      localStorage.setItem('token', data.token);
      localStorage.setItem('username', data.user.username);
      $('loginForm').reset();
      hideModal('loginModal');
      renderAuth();
      toast('Signed in.');
    } catch (err) {
      showError('loginError', errMsg(err));
    }
  });

  /* ---------- Categories ---------- */
  async function loadCategories() {
    const { data } = await http.get('/categories');
    categories = data;

    const current = $('filterCategory').value;
    $('filterCategory').innerHTML =
      '<option value="">All categories</option>' +
      categories.map((c) => `<option value="${c.id}">${esc(c.name)}</option>`).join('');
    $('filterCategory').value = categories.some((c) => String(c.id) === current) ? current : '';

    $('pCategory').innerHTML = categories.map((c) => `<option value="${c.id}">${esc(c.name)}</option>`).join('');
  }

  function renderCategoriesList() {
    const ul = $('categoriesList');
    if (!categories.length) {
      ul.innerHTML = '<li class="list-group-item text-muted">No categories yet.</li>';
      return;
    }
    ul.innerHTML = categories
      .map(
        (c) => `
        <li class="list-group-item d-flex align-items-center justify-content-between gap-2">
          <span>${esc(c.name)} <span class="text-muted small">(${c.productCount})</span></span>
          <span class="btn-group btn-group-sm">
            <button class="btn btn-outline-dark" data-act="rename" data-id="${c.id}">Rename</button>
            <button class="btn btn-outline-danger" data-act="delete" data-id="${c.id}">Delete</button>
          </span>
        </li>`
      )
      .join('');
  }

  $('btnManageCategories').addEventListener('click', async () => {
    clearError('categoriesError');
    await loadCategories();
    renderCategoriesList();
    showModal('categoriesModal');
  });

  $('categoryForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearError('categoriesError');
    try {
      await http.post('/categories', { name: $('newCategory').value });
      $('newCategory').value = '';
      await loadCategories();
      renderCategoriesList();
      toast('Category added.');
    } catch (err) {
      showError('categoriesError', errMsg(err));
    }
  });

  $('categoriesList').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-act]');
    if (!btn) return;
    clearError('categoriesError');
    const id = Number(btn.dataset.id);
    const cat = categories.find((c) => c.id === id);
    try {
      if (btn.dataset.act === 'rename') {
        const name = window.prompt('New name for this category:', cat.name);
        if (name === null) return;
        await http.put('/categories/' + id, { name });
        toast('Category renamed.');
        await loadProducts();
      } else {
        if (!window.confirm('Delete the category "' + cat.name + '"?')) return;
        await http.delete('/categories/' + id);
        toast('Category deleted.');
      }
      await loadCategories();
      renderCategoriesList();
    } catch (err) {
      showError('categoriesError', errMsg(err));
    }
  });

  /* ---------- Products: list ---------- */
  async function loadProducts() {
    const params = {};
    if ($('filterCategory').value) params.categoryId = $('filterCategory').value;
    if ($('filterSearch').value.trim()) params.q = $('filterSearch').value.trim();
    try {
      const { data } = await http.get('/products', { params });
      products = data;
      renderProducts();
    } catch (err) {
      toast(errMsg(err), 'danger');
    }
  }

  function renderProducts() {
    const signedIn = isSignedIn();
    $('resultCount').textContent = products.length + (products.length === 1 ? ' product' : ' products');
    $('emptyState').classList.toggle('d-none', products.length > 0);

    $('products').innerHTML = products
      .map((p) => {
        const stock =
          p.stock > 0 ? `<span class="stock">${p.stock} in stock</span>` : '<span class="stock out">Out of stock</span>';
        const actions = signedIn
          ? `<div class="btn-group btn-group-sm mt-3">
               <button class="btn btn-outline-dark" data-act="edit" data-id="${p.id}">Edit</button>
               <button class="btn btn-outline-danger" data-act="delete" data-id="${p.id}">Delete</button>
             </div>`
          : '';
        return `
        <div class="col-sm-6 col-lg-4 col-xl-3">
          <article class="product-card">
            <img class="thumb" src="${esc(p.image || PLACEHOLDER)}" alt="${p.image ? esc(p.name) : ''}" loading="lazy">
            <div class="body">
              <span class="category">${esc(p.categoryName || 'Uncategorized')}</span>
              <h2 class="name">${esc(p.name)}</h2>
              <p class="desc">${esc(p.description)}</p>
              <div class="d-flex align-items-baseline justify-content-between">
                <span class="price">${money(p.price)}</span>${stock}
              </div>
              ${actions}
            </div>
          </article>
        </div>`;
      })
      .join('');
  }

  let searchTimer;
  $('filterSearch').addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadProducts, 250);
  });
  $('filterCategory').addEventListener('change', loadProducts);

  /* ---------- Products: create / edit / delete ---------- */
  function setPreview(src) {
    $('imagePreview').src = src || PLACEHOLDER;
  }

  function openProductForm(product) {
    clearError('productError');
    $('productForm').reset();
    $('productId').value = product ? product.id : '';
    $('productTitle').textContent = product ? 'Edit product' : 'Add product';
    $('removeImageWrap').classList.toggle('d-none', !(product && product.image));

    if (product) {
      $('pName').value = product.name;
      $('pCategory').value = product.categoryId;
      $('pPrice').value = product.price;
      $('pStock').value = product.stock;
      $('pDescription').value = product.description;
    }
    setPreview(product && product.image);
    showModal('productModal');
  }

  $('btnNewProduct').addEventListener('click', async () => {
    await loadCategories();
    if (!categories.length) {
      toast('Add a category first.', 'danger');
      renderCategoriesList();
      showModal('categoriesModal');
      return;
    }
    openProductForm(null);
  });

  $('pImage').addEventListener('change', () => {
    const f = $('pImage').files[0];
    if (f) {
      setPreview(URL.createObjectURL(f));
      $('pRemoveImage').checked = false;
    }
  });

  $('pRemoveImage').addEventListener('change', () => {
    if ($('pRemoveImage').checked) {
      $('pImage').value = '';
      setPreview(null);
    }
  });

  $('productForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearError('productError');

    const id = $('productId').value;
    const form = new FormData($('productForm')); // includes the image file (multipart)
    const btn = $('productSubmit');
    btn.disabled = true;
    try {
      if (id) await http.put('/products/' + id, form);
      else await http.post('/products', form);
      hideModal('productModal');
      toast(id ? 'Product saved.' : 'Product added.');
      await Promise.all([loadCategories(), loadProducts()]);
    } catch (err) {
      showError('productError', errMsg(err));
    } finally {
      btn.disabled = false;
    }
  });

  $('products').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-act]');
    if (!btn) return;
    const id = Number(btn.dataset.id);
    const product = products.find((p) => p.id === id);
    if (!product) return;

    if (btn.dataset.act === 'edit') {
      await loadCategories();
      openProductForm(product);
    } else if (btn.dataset.act === 'delete') {
      if (!window.confirm('Delete "' + product.name + '"? This cannot be undone.')) return;
      try {
        await http.delete('/products/' + id);
        toast('Product deleted.');
        await Promise.all([loadCategories(), loadProducts()]);
      } catch (err) {
        toast(errMsg(err), 'danger');
      }
    }
  });

  /* ---------- Init ---------- */
  (async function init() {
    // Verify a stored token is still valid
    if (isSignedIn()) {
      try {
        await http.get('/auth/me');
      } catch (e) {
        /* interceptor already signed the user out on 401 */
      }
    }
    try {
      await loadCategories();
      await loadProducts();
    } catch (err) {
      toast(errMsg(err), 'danger');
    }
    renderAuth();
  })();
})();
