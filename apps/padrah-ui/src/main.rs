use dioxus::prelude::*;

fn main() {
    dioxus::launch(App);
}

#[component]
fn App() -> Element {
    let mut advanced_mode = use_signal(|| false);

    rsx! {
        document::Link {
            rel: "stylesheet",
            href: asset!("/assets/main.css"),
        }

        div {
            class: "app-shell",
            dir: "rtl",
            header {
                class: "topbar",
                div {
                    class: "brand-lockup",
                    div { class: "brand-mark", "پ" }
                    div {
                        h1 { "پادراه" }
                        p { "اتصال هوشمند، کنترل کامل" }
                    }
                }
                button {
                    class: "mode-switch",
                    onclick: move |_| advanced_mode.set(!advanced_mode()),
                    if advanced_mode() { "حالت ساده" } else { "حالت پیشرفته" }
                }
            }

            main {
                class: "dashboard",
                section {
                    class: "welcome",
                    p { class: "eyebrow", "PADRAH · PRIVATE NETWORK CLIENT" }
                    h2 { "اتصال، با کنترل خودت." }
                    p {
                        class: "intro",
                        "یک تجربه ساده برای استفاده روزمره؛ با ابزارهای دقیق برای کسانی که کنترل بیشتری می‌خواهند."
                    }
                }

                section {
                    class: "connection-card",
                    div {
                        class: "connection-status",
                        span { class: "status-indicator" }
                        span { "موتور اتصال هنوز متصل نشده است" }
                    }
                    div { class: "connection-orb", span { "پ" } }
                    h3 { "آماده‌سازی زیرساخت اتصال" }
                    p {
                        "رابط کاربری و هسته سیاست مسیریابی در حال توسعه‌اند. تا زمان تکمیل و آزمون موتور شبکه، وضعیت اتصال به‌صورت واقعی گزارش نخواهد شد."
                    }
                    button {
                        class: "connect-button",
                        disabled: true,
                        "اتصال در نسخه توسعه فعال نیست"
                    }
                    small { "نسخه توسعه · بدون تونل شبکه فعال" }
                }

                section {
                    class: "overview-grid",
                    article {
                        class: "info-card",
                        span { class: "card-label", "مسیریابی" }
                        strong { "Smart Routing" }
                        p { "قواعد شفاف و قابل بررسی برای انتخاب مسیر ترافیک." }
                    }
                    article {
                        class: "info-card",
                        span { class: "card-label", "حریم خصوصی" }
                        strong { "Local-first" }
                        p { "بدون جمع‌آوری پنهانی داده و بدون ارسال غیرضروری اطلاعات." }
                    }
                    article {
                        class: "info-card",
                        span { class: "card-label", "کنترل" }
                        strong { "Easy by default" }
                        p { "رابط ساده در شروع؛ تنظیمات تخصصی فقط در صورت نیاز." }
                    }
                }

                if advanced_mode() {
                    section {
                        class: "advanced-panel",
                        h3 { "کنترل پیشرفته" }
                        p { "این بخش تا زمان پیاده‌سازی و آزمون هر قابلیت، فقط وضعیت واقعی آن را نمایش می‌دهد." }
                        ul {
                            li { "Rule Engine: پیاده‌سازی اولیه در هسته Rust" }
                            li { "Protocol adapters: هنوز متصل نشده‌اند" }
                            li { "DNS و Leak Protection: در مرحله طراحی امنیتی" }
                            li { "Platform VPN service: هنوز پیاده‌سازی نشده است" }
                        }
                    }
                }
            }

            footer { "PADRAH · Built with Rust and Dioxus" }
        }
    }
}
