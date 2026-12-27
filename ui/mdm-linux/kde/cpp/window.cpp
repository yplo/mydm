// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The Qt part of mydm-kde: one program per window, the QML engine, and `backend`, through which the
// QML asks the Rust part. Everything passes as JSON text, so this file knows nothing about MyDM.

#include <QApplication>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QIcon>
#include <QJSValue>
#include <QPointer>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QThreadPool>
#include <QVariantMap>
#include <QWindow>

// src/main.rs. The answer is freed with mydm_free.
extern "C" char *mydm_call(const char *json, size_t len);
extern "C" void mydm_free(char *answer);

static QString callRust(const QString &json)
{
    const QByteArray in = json.toUtf8();
    char *out = mydm_call(in.constData(), size_t(in.size()));
    const QString answer = QString::fromUtf8(out);
    mydm_free(out);
    return answer;
}

class Backend : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.freedesktop.Application")

public:
    // Quick questions only: this waits.
    Q_INVOKABLE QString now(const QString &json) { return callRust(json); }

    // Asks on another thread; `answered` brings the answer with the same id.
    Q_INVOKABLE int ask(const QString &json)
    {
        const int id = ++m_last;
        QPointer<Backend> self(this);
        QThreadPool::globalInstance()->start([self, id, json] {
            const QString answer = callRust(json);
            // The program may be closing: qApp outlives the pool's threads, `self` may not.
            QMetaObject::invokeMethod(qApp, [self, id, answer] {
                if (self)
                    Q_EMIT self->answered(id, answer);
            });
        });
        return id;
    }

    QPointer<QWindow> window;

public Q_SLOTS:
    // Opened a second time: org.freedesktop.Application's Activate, sent by the second program.
    void Activate(const QVariantMap &platformData)
    {
        if (!window)
            return;
        const QByteArray token = platformData.value(QStringLiteral("activation-token")).toByteArray();
        if (!token.isEmpty())
            qputenv("XDG_ACTIVATION_TOKEN", token);
        if (window->visibility() == QWindow::Minimized)
            window->showNormal();
        window->raise();
        window->requestActivate();
    }

Q_SIGNALS:
    void answered(int id, const QString &json);

private:
    int m_last = 0;
};

// True when a window of this kind was already open, and now comes to the front.
static bool alreadyOpen(const QString &id, Backend *backend)
{
    QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected())
        return false;
    const QString path = QLatin1Char('/') + QString(id).replace(QLatin1Char('.'), QLatin1Char('/'));
    bus.registerObject(path, backend, QDBusConnection::ExportAllSlots);
    if (bus.registerService(id))
        return false;
    QDBusMessage m = QDBusMessage::createMethodCall(id, path, QStringLiteral("org.freedesktop.Application"), QStringLiteral("Activate"));
    QVariantMap data;
    const QByteArray token = qgetenv("XDG_ACTIVATION_TOKEN");
    if (!token.isEmpty())
        data.insert(QStringLiteral("activation-token"), QString::fromLatin1(token));
    m << data;
    return bus.call(m, QDBus::Block, 5000).type() == QDBusMessage::ReplyMessage;
}

extern "C" int mydm_run(const char *id, const char *launcher, const char *title, const char *page, const char *start, const char *version)
{
    static int argc = 1;
    static char name[] = "mydm-kde";
    static char *argv[] = {name, nullptr};
    // Plasma's own look, unless the session chose another.
    if (qEnvironmentVariableIsEmpty("QT_QUICK_CONTROLS_STYLE"))
        qputenv("QT_QUICK_CONTROLS_STYLE", "org.kde.desktop");
    QApplication app(argc, argv);
    const QString appId = QString::fromUtf8(id);
    app.setApplicationName(QString::fromUtf8(launcher));
    app.setApplicationDisplayName(QString::fromUtf8(title));
    app.setApplicationVersion(QString::fromUtf8(version));
    app.setDesktopFileName(QString::fromUtf8(launcher));
    app.setWindowIcon(QIcon::fromTheme(QStringLiteral("mydm")));

    Backend backend;
    if (alreadyOpen(appId, &backend))
        return 0;
    QQmlApplicationEngine engine;
    engine.rootContext()->setContextProperty(QStringLiteral("backend"), &backend);
    engine.rootContext()->setContextProperty(QStringLiteral("startWith"), QString::fromUtf8(start));
    engine.load(QUrl(QStringLiteral("qrc:/mydm/") + QString::fromUtf8(page)));
    if (engine.rootObjects().isEmpty())
        return 3; // Kirigami is missing: the caller opens the window another way.
    backend.window = qobject_cast<QWindow *>(engine.rootObjects().constFirst());
    return app.exec();
}

// rcc's code; it is in a static library, so it has to be named to be linked.
extern int qInitResources_mydm();
extern "C" void mydm_resources() { qInitResources_mydm(); }

#include "window.moc"
