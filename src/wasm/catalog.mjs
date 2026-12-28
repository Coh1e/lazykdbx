export function parseCatalog(text) {
    const nodes=new Map(), stack=[];
    let root,entry,trash;
    function invalid(){throw Error('Invalid catalog');}
    for (const line of text.split('\n')) {
        const tag=line[0], data=line.slice(1);
        const parent=stack.at(-1);
        if (!tag) {entry=null; continue;}
        if (tag==='R') {trash=data;continue;}
        if (tag==='-') {if(!stack.pop()) invalid();continue;}
        if (tag==='S') {if(!parent) invalid();parent.enabled=data==='1';continue;}
        if (tag==='G' || tag==='E') {
            const uuid=data.slice(0,32);
            if (!/^[0-9a-f]{32}$/.test(uuid) || nodes.has(uuid)) invalid();
            const node={uuid,parent,title:'',user:'',url:'',fields:[]};
            if (parent) parent.children.push(node);
            else if (root || tag==='E') invalid();
            else root=node;
            nodes.set(uuid,node);
            if (tag==='G') {
                node.children=[];
                node.title=data.slice(33);
                stack.push(node);
            } else entry=node;
            continue;
        }
        if (!entry) invalid();
        if (tag==='K') entry.fields.push(data);
        else if (tag==='T') entry.title=data;
        else if (tag==='U') entry.user=data;
        else if (tag==='W') entry.url=data;
        else invalid();
    }
    if (!root || stack.length) invalid();
    for (const node of nodes.values()) {
        node.trash=node.uuid===trash || Boolean(node.parent?.trash);
        node.searchable=node.enabled ?? node.parent?.searchable ?? true;
    }
    function list(group,query) {
        const term=query.trim().toLowerCase();
        if (!term) return group.children;
        return [...nodes.values()].filter(node=>!node.children && !node.trash && node.searchable &&
            [node.title,node.user,node.url].some(s=>s.toLowerCase().includes(term)));
    }
    return {root,nodes,list};
}
