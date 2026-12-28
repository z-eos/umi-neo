import { hasAside, loadTree, saveTree, getJson, showSearch } from './tree-common.js';

// Import Vue components from global Vue object
const { defineComponent, ref, reactive, computed, createApp } = Vue;

/**
 * IPAM: the IPv4 addresses and networks which are in LDAP, and what is
 * between them. A row, as Umi::Ipam (lib/Umi/Ipam.pm) describes it, with
 *
 *   children  rows below it, absent until it is opened
 *   isOpen    they are shown
 *   host      DNS name, asked for when the mouse is over the address
 *
 * The tree is read with all levels down to the /24 networks. A /24 or a
 * narrower network is asked for each time it is opened, since its free
 * addresses are there to be taken. Stretches with nothing in LDAP are
 * divided here.
 */
const ipamtree = ref({});
const state = reactive({ error: '' });
let toast;

const save = () => saveTree('ipam', ipamtree.value);

const attempt = async request => {
  state.error = '';
  try {
    return await request();
  } catch (error) {
    state.error = error.message;
  }
};

const toNumber = ip => ip.split('.').reduce((n, octet) => n * 256 + Number(octet), 0);
const toIp = n => [24, 16, 8, 0].map(bits => Math.floor(n / 2 ** bits) % 256).join('.');

/**
 * Rows of a stretch that is not in LDAP: its /16 networks, or the /24 ones
 * if it is within one /16
 */
const splitGap = ({ from, to, lan }) => {
  const [first, last] = [toNumber(from), toNumber(to)];
  const wide = Math.floor(first / 65536) !== Math.floor(last / 65536);
  const size = wide ? 65536 : 256;
  const rows = [];
  for (let n = first; n <= last;) {
    const end = Math.min(last, n - n % size + size - 1);
    const whole = end - n + 1 === size;
    const name = whole ? toIp(n).split('.').slice(0, wide ? 2 : 3).join('.') : `${toIp(n)} - ${toIp(end)}`;
    rows.push(whole && !wide
      ? { type: 'block', name, net: `${toIp(n)}/24`, used: 0, free: 254, owners: [], lan }
      : { type: 'gap', name, from: toIp(n), to: toIp(end), lan });
    n = end + 1;
  }
  return rows;
};

/** The addresses of a free stretch, one by one */
const splitFree = ({ from, to, dhcp, lan }) => {
  const rows = [];
  for (let n = toNumber(from); n <= toNumber(to); n++) {
    rows.push({ type: 'free', name: toIp(n), from: toIp(n), to: toIp(n), dhcp, lan });
  }
  return rows;
};

/** Show the entries an LDAP filter finds; Umi adds the outer parentheses */
const showFound = filter => showSearch({
  search_base_case: 'search_global',
  search_filter: filter.replace(/^\((.*)\)$/s, '$1'),
  search_scope: 'sub'
});

const askLevel = async (net, deep) => {
  const query = new URLSearchParams();
  if (net) query.set('net', net);
  if (deep) query.set('deep', 1);
  return (await getJson('/tool/ipa-tree?' + query)).children;
};

// what an entry has the address or network for, in one word
const KINDS = {
  ipHostNumber: 'host',
  dhcpStatements: 'dhcp',
  umiOvpnCfgIfconfigPush: 'ovpn',
  umiOvpnCfgIroute: 'iroute',
  umiOvpnCfgServer: 'server',
  umiOvpnCfgRoute: 'route'
};

const listDns = owners => owners.map(({ attr, dn }) => `${attr}: ${dn}`).join('\n');

/** Names of up to two owners, and the number of the others */
const listNames = names => {
  const all = [...new Set(names)];
  return all.slice(0, 2).join(', ') + (all.length > 2 ? ` +${all.length - 2}` : '');
};

export const IpamTreeItem = defineComponent({
  name: 'IpamTreeItem',
  template: '#ipam-template',
  props: {
    ipaitem: {
      type: Object,
      required: true
    }
  },
  setup(props) {
    const busy = ref(false); // rows below are being read

    const isNet = computed(() => props.ipaitem.type === 'net' || props.ipaitem.type === 'block');
    const isSingleFree = computed(() =>
      props.ipaitem.type === 'free' && props.ipaitem.from === props.ipaitem.to);
    const isFolder = computed(() =>
      isNet.value || props.ipaitem.type === 'gap' || (props.ipaitem.type === 'free' && !isSingleFree.value));

    /** What is known of the row, beside its name: [ { text, title }, ... ] */
    const labels = computed(() => {
      const { type, used, free, dhcp, lan, owners = [] } = props.ipaitem;
      const clients = type === 'addr' ? [] : owners.filter(({ attr }) => attr === 'umiOvpnCfgIroute');
      const others = owners.filter(owner => !clients.includes(owner));
      const freeTitle = 'not in LDAP' + (lan ? `, free in the LAN of ${lan}` : '');
      const list = [];
      if (type === 'gap') list.push({ text: 'empty', title: 'no address of it is in LDAP' + (lan ? `, LAN of ${lan}` : '') });
      if (clients.length) {
        list.push({
          text: `used by ${listNames(clients.map(({ name }) => name))}`,
          title: `the whole network is routed to the client\n${listDns(clients)}`
        });
      }
      if (used) {
        list.push({
          text: clients.length ? `${used} in LDAP` : `${used} used`,
          title: 'number of its addresses that are in LDAP'
        });
      }
      if (free) list.push({ text: `${free} free`, title: `number of addresses ${freeTitle}` });
      if (type === 'free') list.push({ text: 'free', title: freeTitle });
      if (dhcp) list.push({ text: 'dhcp', title: 'within a dhcpRange, the DHCP server may give it to any host' });
      if (others.length) {
        list.push({
          text: listNames(others.map(({ attr, name }) => `${KINDS[attr] || attr} ${name}`)),
          title: listDns(others)
        });
      }
      return list;
    });

    /** Why there is a warning, if there is one */
    const conflict = computed(() => {
      const list = props.ipaitem.conflict;
      if (!list) return '';
      return (props.ipaitem.type === 'addr'
        ? 'Conflict: several entries have this address'
        : 'Conflict: the network is routed to several clients')
        + list.map(({ net, dn }) => `\n${net}  ${dn}`).join('');
    });

    /** Tooltip of the address or network itself */
    const title = computed(() => {
      const { type, host } = props.ipaitem;
      if (type === 'edge') return 'network or broadcast address, not offered';
      if (isSingleFree.value) return 'click to copy to clipboard';
      return host ? `DNS: ${host}` : '';
    });

    /** Colour of the DNS answer: a name, no name, an error */
    const dnsClass = computed(() => {
      const { host } = props.ipaitem;
      if (!host) return '';
      if (host === 'NXDOMAIN') return 'text-warning-emphasis';
      return host.includes('.') ? 'text-success-emphasis' : 'text-danger-emphasis';
    });

    const open = async deep => {
      const row = props.ipaitem;
      if (row.type === 'gap') {
        row.children = splitGap(row);
      } else if (row.type === 'free') {
        row.children = splitFree(row);
      } else if (deep || !row.children || Number(row.net.split('/')[1]) >= 24) {
        busy.value = true;
        const rows = await attempt(() => askLevel(row.net, deep));
        busy.value = false;
        if (!rows) return; // stays closed: nothing old is offered
        row.children = rows;
      }
      row.isOpen = true;
      const openAll = rows => rows.forEach(child => {
        if (child.children) { child.isOpen = true; openAll(child.children); }
      });
      if (deep && isNet.value) openAll(row.children);
    };

    /**
     * Open or close the row
     * @param {Boolean} deep - With all that is in LDAP below it
     */
    const toggle = async deep => {
      if (busy.value || !isFolder.value) return;
      if (props.ipaitem.isOpen) props.ipaitem.isOpen = false;
      else await open(deep);
      save();
    };

    /** Show the entries of the row in the working field */
    const showOwners = () => {
      const dns = [...new Set(props.ipaitem.owners.map(({ dn }) => dn))];
      if (dns.length === 1) {
        return attempt(() => showSearch({ search_base_case: dns[0], search_scope: 'base' }));
      }
      const escape = dn => dn.replace(/[\\*()\0]/g, c => '\\' + c.charCodeAt(0).toString(16).padStart(2, '0'));
      return attempt(() => showFound(`(|${dns.map(dn => `(entryDN=${escape(dn)})`).join('')})`));
    };

    const copyText = event => {
      const range = document.createRange();
      range.selectNodeContents(event.currentTarget);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      document.execCommand('copy');
      selection.removeAllRanges();
      document.getElementById('ip-copied').textContent = props.ipaitem.name;
      if (toast) toast.show();
    };

    const click = event => {
      if (isSingleFree.value) copyText(event);
      else if (props.ipaitem.owners && props.ipaitem.owners.length) showOwners();
      else toggle(false);
    };

    /** Show all entries with an address or a network in this one */
    const ctrlClick = () => {
      if (!isNet.value) {
        if (props.ipaitem.type === 'addr') showOwners();
        return;
      }
      attempt(async () => {
        const { filter } = await getJson('/tool/ipa-tree?' + new URLSearchParams({ net: props.ipaitem.net, filter: 1 }));
        await showFound(filter);
      });
    };

    /** Resolve an address in use, once */
    const resolveThis = async () => {
      const row = props.ipaitem;
      if (row.type !== 'addr' || row.host !== undefined) return;
      row.host = '';
      try {
        const response = await fetch('/tool/resolve?type=ptr&name=' + row.name);
        if (response.ok) row.host = await response.text();
      } catch (error) {
        console.error('IPAM: Error resolving item:', error);
      }
    };

    return {
      busy,
      click,
      conflict,
      ctrlClick,
      dnsClass,
      isFolder,
      labels,
      resolveThis,
      title,
      toggle
    };
  }
});

if (hasAside) {
  const app = createApp({
    setup() {
      const loading = ref(false);

      /**
       * Read the top of the tree anew; networks are closed
       */
      const getIpaTreeData = async () => {
        if (loading.value) return;
        loading.value = true;
        const children = await attempt(() => askLevel('', false));
        loading.value = false;
        if (!children) return; // keep what is shown
        ipamtree.value = { children };
        save();
      };

      // the first time only when the tab is looked at
      ipamtree.value = loadTree('ipam') || {};
      document.getElementById('ipamTreeTab').addEventListener('shown.bs.tab', () => {
        if (!ipamtree.value.children) getIpaTreeData();
      });

      return {
        getIpaTreeData,
        ipamtree,
        loading,
        state
      };
    },

    mounted() {
      const toastEl = document.getElementById('ip-copied-toast');
      if (toastEl) toast = new bootstrap.Toast(toastEl);
    }
  });

  app.component('ipam-tree-item', IpamTreeItem);
  app.mount('#ipam-tree');
}
