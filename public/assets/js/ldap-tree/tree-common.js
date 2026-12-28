/**
 * What both sidebar trees, LDAP tree and IPAM, have in common: a copy of
 * the tree kept while the user goes from page to page, requests that
 * answer with JSON, and the search result in the working field.
 *
 * The copy is in sessionStorage: each browser tab has its own, and it is
 * gone when that tab is closed. It is used only for the user it was saved
 * for, and removed on any page without the sidebar, which is where logout
 * leads.
 */

const KEYS = ['ldapTree', 'ipam'];
const OLD_KEYS = ['ldapTree', 'ipamTree'];

// the sidebar is there only for a logged in user who may use it
const aside = document.querySelector('#aside [data-uid]');
export const hasAside = aside !== null;

// versions before 0.20.0 kept the trees in localStorage, also after logout
OLD_KEYS.forEach(key => localStorage.removeItem(key));
sessionStorage.removeItem('ipamTree'); // 0.20.0
if (!hasAside) KEYS.forEach(key => sessionStorage.removeItem(key));

/**
 * @param {String} key - ldapTree or ipam
 * @returns {Object|null} The saved tree of this user
 */
export const loadTree = key => {
  try {
    const saved = JSON.parse(sessionStorage.getItem(key));
    return saved && saved.uid === aside.dataset.uid ? saved.tree : null;
  } catch {
    return null;
  }
};

/**
 * Save the tree. One too big for the browser is not saved: it still works
 * on this page, and is loaded anew on the next.
 */
export const saveTree = (key, tree) => {
  try {
    sessionStorage.setItem(key, JSON.stringify({ uid: aside.dataset.uid, tree }));
  } catch (error) {
    sessionStorage.removeItem(key);
    console.warn(`${key} is not saved:`, error);
  }
};

/**
 * GET JSON. Throws an Error with a text for the user.
 */
export const getJson = async url => {
  let response;
  try {
    response = await fetch(url);
  } catch {
    throw new Error('Umi does not answer');
  }
  // an expired session is answered with the login page
  if (!(response.headers.get('content-type') || '').includes('json')) {
    throw new Error(response.ok ? 'no data, please reload the page' : `error ${response.status}`);
  }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `error ${response.status}`);
  return data;
};

/**
 * Show a search result in the working field
 * @param {Object} params - Fields of the search form
 */
export const showSearch = async params => {
  // POST: a filter may be longer than a URL can be
  const response = await fetch('/search/common', {
    method: 'POST',
    body: new URLSearchParams({ no_layout: 1, ...params })
  });
  if (!response.ok) throw new Error(`search: error ${response.status}`);

  // jQuery runs the scripts of the page, innerHTML would not
  $('#workingfield').html(await response.text());
  window.scrollTo({ top: 0, behavior: 'smooth' });
};
