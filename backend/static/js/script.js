document.addEventListener("DOMContentLoaded", () => {
    lucide.createIcons();
    animateCounters();
    loadSeverityChart();
    loadTrendChart();
});

// Sidebar Toggle

function toggleSidebar(){
    const sidebar = document.getElementById("sidebar");
    if(window.innerWidth <= 992){
        sidebar.classList.toggle("active");
    }
    else{
        sidebar.classList.toggle("collapsed");
    }
}

// Severity Pie Chart

function loadSeverityChart(){
    const ctx = document.getElementById("severityChart");
    if(!ctx) return;
    new Chart(ctx,{
        type:"pie",
        data:{
            labels:[
                "Critical",
                "High",
                "Medium",
                "Low"
            ],
            datasets:[{
                data:[
                    critical_count,
                    high_count,
                    medium_count,
                    low_count
                ]
            }]
        },
        options:{
            responsive:true,
            maintainAspectRatio:false,
            plugins:{
                legend:{
                    labels:{
                        color:"#29dfff"
                    }
                }
            }
        }
    });
}

// Trend Chart

function loadTrendChart(){
    const ctx = document.getElementById("trendChart");
    if(!ctx) return;
    new Chart(ctx,{
        type:"line",
        data:{
            labels:trendLabels,
            datasets:[{
                label:"Vulnerabilities Found",
                data:trendValues,
                tension:.35,
                fill:true,
                borderColor:"#04ffab",
                backgroundColor:"rgba(4,255,171,0.08)",
                pointBackgroundColor:"#04ffab",
                pointRadius:5,
            }]
        },
        options:{
            responsive:true,
            maintainAspectRatio:false,
            scales:{
                x:{
                    ticks:{
                        color:"#29dfff",
                        maxRotation:30,
                        font:{ size:8 }
                    },
                    grid:{ color:"rgba(4,255,171,0.05)" }
                },
                y:{
                    beginAtZero:true,
                    ticks:{
                        color:"#29dfff",
                        stepSize:1,
                        font:{ size:8 }
                    },
                    grid:{ color:"rgba(4,255,171,0.05)" }
                }
            },
            plugins:{
                legend:{
                    labels:{ color:"#29dfff", font:{ size:8 } }
                },
                tooltip:{
                    callbacks:{
                        label: ctx => `${ctx.parsed.y} findings`
                    }
                }
            }
        }
    });
}

// Counter Animation

function animateCounters(){
    const counters=document.querySelectorAll(".overview-card h1");
    counters.forEach(counter=>{
        const text=counter.innerText;
        const value=parseFloat(text);
        if(isNaN(value)) return;
        let start=0;
        const increment=value/40;
        const timer=setInterval(()=>{
            start+=increment;
            if(start>=value){
                counter.innerText=text;
                clearInterval(timer);
            }
            else{
                if(text.includes("%")){
                    counter.innerText=Math.floor(start)+"%";
                }
                else{
                    counter.innerText=Math.floor(start);
                }
            }
        },20);
    });
}

// Refresh Dashboard

function refreshDashboard(){
    location.reload();
}

// Auto Refresh Every 5 Minutes

setInterval(()=>{
    refreshDashboard();
},300000);

// Responsive Sidebar

window.addEventListener("resize",()=>{
    const sidebar=document.getElementById("sidebar");
    if(window.innerWidth>992){
        sidebar.classList.remove("active");
    }
});

function togglePassword(fieldId) {
    const input = document.getElementById(fieldId);
    const icon = document.getElementById('eye-' + fieldId);
    if (input.type === 'password') {
        input.type = 'text';
        icon.setAttribute('data-lucide', 'eye-off');
    } else {
        input.type = 'password';
        icon.setAttribute('data-lucide', 'eye');
    }
    lucide.createIcons();
}

const password = document.getElementById("password");
password.addEventListener("input", validatePassword);
function validatePassword(){
    const value = password.value;
    if(value.length === 0){
        document.getElementById("strengthFill").style.width = "0%";
        document.getElementById("strengthFill").style.background = "transparent";
        document.getElementById("strengthText").innerHTML = "";
        updateRule("lengthIcon", false);
        updateRule("upperIcon", false);
        updateRule("lowerIcon", false);
        updateRule("numberIcon", false);
        updateRule("specialIcon", false);
        return;
    }
    let score = 0;
    updateRule("lengthIcon", value.length >= 10);
    updateRule("upperIcon", /[A-Z]/.test(value));
    updateRule("lowerIcon", /[a-z]/.test(value));
    updateRule("numberIcon", /[0-9]/.test(value));
    updateRule("specialIcon", /[^A-Za-z0-9]/.test(value));
    if(value.length >= 10) score++;
    if(/[A-Z]/.test(value)) score++;
    if(/[a-z]/.test(value)) score++;
    if(/[0-9]/.test(value)) score++;
    if(/[^A-Za-z0-9]/.test(value)) score++;
    let percentage = score * 20;
    const fill = document.getElementById("strengthFill");
    const text = document.getElementById("strengthText");
    if(score <= 2){
        fill.style.width = "33%";
        fill.style.background = "#ff4d4d";
        text.innerHTML = percentage + "% • Weak";
    }
    else if(score <= 4){
        fill.style.width = "66%";
        fill.style.background = "#ffb300";
        text.innerHTML = percentage + "% • Medium";
    }
    else{
        fill.style.width = "100%";
        fill.style.background = "#04ffab";
        text.innerHTML = percentage + "% • Strong";
    }
}

function updateRule(id, valid){
    const container = document.getElementById(id);
    const tick = container.querySelector(".tick");
    const cross = container.querySelector(".cross");
    if(valid){
        tick.style.display = "inline-block";
        cross.style.display = "none";
    }
    else{
        tick.style.display = "none";
        cross.style.display = "inline-block";
    }
}