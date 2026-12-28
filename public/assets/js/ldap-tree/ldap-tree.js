import { hasAside, loadTree, saveTree, getJson } from './tree-common.js';

// Import Vue components from global Vue object
const { defineComponent, ref, reactive, computed, createApp } = Vue;

/**
 * The LDAP tree of the sidebar. A node is
 *
 *   name      RDN
 *   dn        DN
 *   folder    there are entries below it
 *   children  these entries, absent until they are read from LDAP
 *   isOpen    they are shown
 *
 * Entries are read when a branch is opened for the first time, only those
 * directly under it. Ctrl+Click reads the whole branch.
 */
const tree = ref({});
const state = reactive({ error: '' });

const save = () => saveTree('ldapTree', tree.value);

/**
 * Run a request, show its error in the tab
 */
const attempt = async request => {
  state.error = '';
  try {
    return await request();
  } catch (error) {
    state.error = error.message;
  }
};

/**
 * Read the entries under a DN
 * @param {String} dn - Base DN, empty for the top of the directory
 * @param {Boolean} whole - The whole branch, not only the next level
 */
const readBranch = async (dn, whole) => {
  const query = new URLSearchParams();
  if (dn) query.set('base', dn);
  if (whole) query.set('scope', 'sub');
  const data = await getJson('/tool/ldap-tree?' + query);
  if (data.error) state.error = data.error; // only a part was received
  return data;
};

/**
 * Tree item component for displaying LDAP entries
 * Provides functionality for expanding/collapsing nodes and viewing LDAP data
 */
export const LdapTreeItem = defineComponent({
  name: 'LdapTreeItem',
  template: '#item-template',
  props: {
    item: {
      type: Object,
      required: true
    }
  },
  setup(props) {
    // Entries of this item are being read
    const busy = ref(false);

    const isFolder = computed(() =>
      props.item.children ? props.item.children.length > 0 : props.item.folder
    );

    const read = async whole => {
      busy.value = true;
      const data = await attempt(() => readBranch(props.item.dn, whole));
      busy.value = false;
      if (data) props.item.children = data.children;
      return Boolean(data);
    };

    /**
     * Recursively set open state for an item and all its children
     * @param {Object} branch - Branch to modify
     * @param {Boolean} isOpenState - State to set (true=open, false=closed)
     */
    const setState = (branch, isOpenState) => {
      if (!branch.children) return;
      branch.isOpen = isOpenState;
      branch.children.forEach(item => setState(item, isOpenState));
    };

    /**
     * Toggle open/close state of current item
     */
    const toggleItem = async () => {
      if (busy.value) return;
      if (!props.item.isOpen && !props.item.children && !await read(false)) return;
      props.item.isOpen = !props.item.isOpen;
      save();
    };

    /**
     * Toggle entire tree/subtree open or closed
     */
    const toggleTree = async () => {
      if (busy.value) return;
      const open = !props.item.isOpen;
      if (open && !await read(true)) return;
      setState(props.item, open);
      save();
    };

    /**
     * Show the details of an LDAP item in the working field
     * @param {Boolean} scope - If true, show subtree; if false, show only this item
     */
    const showItem = scope => attempt(async () => {
      const query = new URLSearchParams({
        no_layout: 1,
        search_scope: scope ? 'sub' : 'base',
        search_base_case: props.item.dn
      });
      const response = await fetch('/search/common?' + query);
      if (!response.ok) throw new Error(`${props.item.dn}: error ${response.status}`);

      // jQuery runs the scripts of the page, innerHTML would not
      $('#workingfield').html(await response.text());
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });

    return {
      busy,
      isFolder,
      toggleItem,
      toggleTree,
      showItem
    };
  }
});

if (hasAside) {
  const app = createApp({
    setup() {
      const loading = ref(false);

      /**
       * Read the top of the tree anew; branches are closed
       */
      const getTreeData = async () => {
        if (loading.value) return;
        loading.value = true;
        const data = await attempt(() => readBranch('', false));
        loading.value = false;
        if (!data) return; // keep what is shown
        tree.value = { ...data, isOpen: true };
        save();
      };

      const saved = loadTree('ldapTree');
      if (saved) tree.value = saved;
      else getTreeData();

      return {
        tree,
        state,
        loading,
        getTreeData
      };
    }
  });

  app.component('ldap-tree-item', LdapTreeItem);
  app.mount('#ldap-tree');
}
