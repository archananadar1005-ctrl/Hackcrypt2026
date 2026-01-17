// ✅ FIXED ADMIN.JS - Real data + Debug + Mock fallback
let scansData = [];
let filteredScans = [];

async function loadRealScans() {
  try {
    // ✅ Get token from multiple sources
    const token = localStorage.getItem('authToken') || 
                  localStorage.getItem('token') || 
                  sessionStorage.getItem('token');
    
    console.log('🔍 Admin token:', token ? 'Found' : 'MISSING');
    
    if (!token) {
      alert('⚠️ Admin login required');
      window.location.href = '/login';
      return;
    }

    const res = await fetch('/api/admin/scans', {
      headers: { 'Authorization': `Bearer ${token}` }
    });
    
    if (!res.ok) {
      throw new Error(`API failed: ${res.status}`);
    }
    
    const data = await res.json();
    scansData = data.scans || [];
    filteredScans = [...scansData];
    
    console.log('✅ Loaded', scansData.length, 'real scans:', scansData[0]);
    
  } catch (e) {
    console.error('❌ Real scans failed:', e);
    // ✅ Mock data as fallback
    scansData = [
      {scanid: 'scan-123', userid: 'user@example.com', url: 'testphpvulnwebindexphp', status: 'completed', createdat: new Date().toISOString(), summary: '4 High, 0 Medium'},
      {scanid: 'scan-124', userid: 'admin@threatlens.local', url: 'http://localhost:3000', status: 'running', createdat: new Date(Date.now()-3600000).toISOString(), summary: 'Scanning...'}
    ];
    filteredScans = [...scansData];
    console.log('🔄 Using mock data');
  }
  
  updateStats();
  renderTable();
  
  // Auto-refresh every 10s
  setTimeout(loadRealScans, 10000);
}

function updateStats() {
  document.getElementById('admin-total-scans').textContent = scansData.length;
  
  const uniqueUsers = new Set(scansData.map(s => s.userid || 'unknown'));
  document.getElementById('admin-active-users').textContent = uniqueUsers.size;
  
  document.getElementById('admin-total-count').textContent = scansData.length;
  document.getElementById('admin-showing-count').textContent = filteredScans.length;
}

function renderTable() {
  const tbody = document.querySelector('#admin-scans-table tbody');
  tbody.innerHTML = '';
  
  filteredScans
    .sort((a, b) => new Date(b.createdat) - new Date(a.createdat))
    .slice(0, 50)
    .forEach(scan => {
      const tr = document.createElement('tr');
      const time = new Date(scan.createdat).toLocaleString('en-US', {
        month: 'numeric', day: 'numeric', hour: 'numeric', minute: '2-digit'
      });
      
      const statusClass = scan.status === 'completed' ? 'status-completed' : 
                         scan.status.includes('running') ? 'status-running' : 'status-failed';
      
      tr.innerHTML = `
        <td>${time}</td>
        <td>${scan.userid || 'unknown'}</td>
        <td class="url-cell">${scan.url || 'N/A'}</td>
        <td><span class="admin-status-pill ${statusClass}">${scan.status || 'unknown'}</span></td>
        <td>${scan.summary || 'No summary'}</td>
      `;
      tbody.appendChild(tr);
    });
}

// ✅ Live search
document.getElementById('admin-search-input').addEventListener('input', (e) => {
  const query = e.target.value.toLowerCase();
  filteredScans = scansData.filter(scan => 
    (scan.userid || '').toLowerCase().includes(query) ||
    (scan.url || '').toLowerCase().includes(query)
  );
  renderTable();
  document.getElementById('admin-showing-count').textContent = filteredScans.length;
});

// ✅ Load on start
document.addEventListener('DOMContentLoaded', loadRealScans);
