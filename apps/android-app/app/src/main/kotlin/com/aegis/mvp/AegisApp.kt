package com.aegis.mvp

import android.app.Application
import com.aegis.mvp.di.AppContainer

/**
 * AEGIS Android application root.
 *
 * Owns the [AppContainer] (manual DI graph). Loading of the uniffi-generated native
 * library is left to the generated bindings themselves — no `System.loadLibrary` call
 * here. Adding behavior to this class beyond container ownership is out of Phase 4.3a
 * scope; touch only when wiring real flows in 4.3b.
 */
class AegisApp : Application() {

    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(applicationContext)
    }
}
